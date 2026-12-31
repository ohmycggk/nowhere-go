package portal

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/dgram"
	"github.com/ohmycggk/nowhere-go/qio"
	nwruntime "github.com/ohmycggk/nowhere-go/runtime"
	"github.com/ohmycggk/nowhere-go/wire"
)

type exhaustedBusinessStream struct {
	bytes.Buffer
	id uint64
}

func (s *exhaustedBusinessStream) ID() uint64                       { return s.id }
func (s *exhaustedBusinessStream) Close() error                     { return nil }
func (s *exhaustedBusinessStream) CloseWrite() error                { return nil }
func (s *exhaustedBusinessStream) SetDeadline(time.Time) error      { return nil }
func (s *exhaustedBusinessStream) SetReadDeadline(time.Time) error  { return nil }
func (s *exhaustedBusinessStream) SetWriteDeadline(time.Time) error { return nil }

type exhaustedEgressConn struct {
	relayQIOConn
	stream qio.Stream
	closed atomic.Int32
}

type portalDrainConn struct {
	ctx      context.Context
	cancel   context.CancelFunc
	accepted chan qio.Stream
	closed   atomic.Int32
}

func newPortalDrainConn() *portalDrainConn {
	ctx, cancel := context.WithCancel(context.Background())
	return &portalDrainConn{ctx: ctx, cancel: cancel, accepted: make(chan qio.Stream, 1)}
}

func (c *portalDrainConn) TLSVersion() uint16        { return 0x0304 }
func (c *portalDrainConn) ALPN() string              { return wire.ALPN }
func (c *portalDrainConn) Exporter() ([]byte, error) { return make([]byte, 32), nil }
func (c *portalDrainConn) OpenStream(context.Context) (qio.Stream, error) {
	return nil, errors.New("unused")
}
func (c *portalDrainConn) AcceptStream(ctx context.Context) (qio.Stream, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case stream := <-c.accepted:
		return stream, nil
	}
}
func (c *portalDrainConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (c *portalDrainConn) SendDatagram([]byte) error { return nil }
func (c *portalDrainConn) MaxDatagramSize() int      { return 1200 }
func (c *portalDrainConn) Context() context.Context  { return c.ctx }
func (c *portalDrainConn) RemoteAddr() net.Addr      { return nil }
func (c *portalDrainConn) CloseWithError(uint64, string) error {
	c.closed.Add(1)
	c.cancel()
	return nil
}

func (c *exhaustedEgressConn) OpenStream(context.Context) (qio.Stream, error) {
	return c.stream, nil
}

func (c *exhaustedEgressConn) CloseWithError(uint64, string) error {
	c.closed.Add(1)
	return nil
}

func TestRegistryDrainRetiresOnlyRegistration(t *testing.T) {
	r := newRegistry(8)
	old := &egressSlot{dead: make(chan struct{}), router: dgram.NewRouter(&relayQIOConn{max: 1200}, 0)}
	other := &egressSlot{dead: make(chan struct{})}
	ready := old.router.Register(7)
	r.push(old)
	r.push(other)

	r.drain(old)
	r.drain(old) // idempotent
	if !old.alive() {
		t.Fatal("drain closed the Egress connection")
	}
	select {
	case <-ready.Done():
		t.Fatal("drain closed an already-READY UDP route")
	default:
	}
	claimed, isTLS, ok := r.claim(context.Background(), time.Now().Add(time.Second))
	if !ok || isTLS || claimed != other {
		t.Fatalf("claim after drain = %p TLS=%v ok=%v; want other Egress", claimed, isTLS, ok)
	}

	// A late producer cannot put the drained registration back.
	r.push(old)
	r.drain(other)
	if _, _, ok := r.claim(context.Background(), time.Now().Add(10*time.Millisecond)); ok {
		t.Fatal("drained Egress was requeued and claimed")
	}
}

func TestServeViaEgressExhaustionDrainsClaimedRegistration(t *testing.T) {
	oldConn := &exhaustedEgressConn{
		relayQIOConn: relayQIOConn{max: 1200},
		stream:       &exhaustedBusinessStream{id: uint64(wire.MaxFlowID<<2) + 1},
	}
	old := &egressSlot{conn: oldConn, router: dgram.NewRouter(oldConn, 0), dead: make(chan struct{})}
	other := &egressSlot{dead: make(chan struct{})}
	ready := old.router.Register(7)
	r := newRegistry(8)
	r.push(old)
	r.push(other)
	srv := &Server{
		egress:  true,
		reg:     r,
		udpMode: wire.UDPSocket,
		rt:      nwruntime.Settings{FlowSetupTimeout: time.Second},
	}
	local, remote := net.Pipe()
	defer remote.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.serveViaEgress(context.Background(), wire.FlowUDP, wire.Target{}, &pipe{Reader: local, write: local, closer: local}, nil, 0)
	}()
	if res, err := wire.ReadSetupResult(remote); err != nil || res != wire.SetupFlowLimit {
		t.Fatalf("setup result = %v, %v; want flow limit", res, err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("serveViaEgress hung on exhausted UDPFlowID")
	}
	if oldConn.closed.Load() != 0 {
		t.Fatal("exhaustion closed the shared QUIC connection")
	}
	select {
	case <-ready.Done():
		t.Fatal("exhaustion closed an already-READY route")
	default:
	}
	claimed, _, ok := r.claim(context.Background(), time.Now().Add(time.Second))
	if !ok || claimed != other {
		t.Fatalf("claim after exhaustion = %p ok=%v; want other Egress", claimed, ok)
	}
}

func TestServeEgressConnDrainHasBoundedCleanup(t *testing.T) {
	for _, peerClose := range []bool{false, true} {
		name := "shutdown deadline"
		if peerClose {
			name = "peer close ends drain early"
		}
		t.Run(name, func(t *testing.T) {
			conn := newPortalDrainConn()
			r := newRegistry(8)
			srv := &Server{egress: true, reg: r, rt: nwruntime.Settings{ShutdownTimeout: 40 * time.Millisecond}}
			reg := &exhaustedBusinessStream{}
			done := make(chan struct{})
			go func() {
				defer close(done)
				srv.serveEgressConn(context.Background(), conn, dgram.NewRouter(conn, 0), reg, bufio.NewReader(reg))
			}()
			var slot *egressSlot
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				r.mu.Lock()
				if r.count != 0 {
					slot = r.slots[r.head]
				}
				r.mu.Unlock()
				if slot != nil {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if slot == nil {
				t.Fatal("Egress registration was not published")
			}
			ready := slot.router.Register(7)
			start := time.Now()
			r.drain(slot)
			if conn.closed.Load() != 0 {
				t.Fatal("drain closed the connection before the shutdown window")
			}
			select {
			case <-ready.Done():
				t.Fatal("drain closed an already-READY route")
			default:
			}
			if peerClose {
				time.Sleep(5 * time.Millisecond)
				_ = conn.CloseWithError(0, "peer closed")
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("serveEgressConn did not finish drain cleanup")
			}
			elapsed := time.Since(start)
			if peerClose && elapsed >= 35*time.Millisecond {
				t.Fatalf("peer close did not end drain early: %s", elapsed)
			}
			if !peerClose && elapsed < 35*time.Millisecond {
				t.Fatalf("drain deadline expired early: %s", elapsed)
			}
			if conn.closed.Load() == 0 {
				t.Fatal("connection was not closed by drain cleanup")
			}
		})
	}
}
