package egress

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/dgram"
	"github.com/ohmycggk/nowhere-go/qio"
	nwruntime "github.com/ohmycggk/nowhere-go/runtime"
	"github.com/ohmycggk/nowhere-go/wire"
)

func TestServeOneUDPFlowIDExhaustionDrainsWithoutClosingReadyRoute(t *testing.T) {
	rt, err := nwruntime.Load(testServiceKey, false)
	if err != nil {
		t.Fatal(err)
	}
	peer := newBlockingUDPPeer()
	s := newSession(Config{SharedKey: testServiceKey, Upstream: &stubUpstream{udpPeer: peer}}, nil, rt)
	router := dgram.NewRouter(&stubQIOConn{max: 1200}, 0)
	ready := router.Register(7)
	local, remote := net.Pipe()
	defer remote.Close()
	exhausted := uint64(wire.MaxFlowID<<2) + 1
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serveOne(context.Background(), &pipe{Reader: local, write: local, closer: local}, router, wire.FlowUDP, wire.Target{}, exhausted, true)
	}()
	if res, err := wire.ReadSetupResult(remote); err != nil || res != wire.SetupFlowLimit {
		t.Fatalf("setup result = %v, %v; want flow limit", res, err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("serveOne hung on exhausted UDPFlowID")
	}
	if !s.draining.Load() {
		t.Fatal("Egress was not marked draining")
	}
	select {
	case <-ready.Done():
		t.Fatal("already-READY UDP route was closed")
	default:
	}
}

type drainRegistrationStream struct {
	reader io.Reader
	writer io.Writer
}

func (s *drainRegistrationStream) Read(p []byte) (int, error)  { return s.reader.Read(p) }
func (s *drainRegistrationStream) Write(p []byte) (int, error) { return s.writer.Write(p) }
func (s *drainRegistrationStream) ID() uint64                  { return 0 }
func (s *drainRegistrationStream) Close() error                { return nil }
func (s *drainRegistrationStream) CloseWrite() error           { return nil }
func (s *drainRegistrationStream) SetDeadline(time.Time) error { return nil }
func (s *drainRegistrationStream) SetReadDeadline(time.Time) error {
	return nil
}
func (s *drainRegistrationStream) SetWriteDeadline(time.Time) error { return nil }

type drainQUICConn struct {
	ctx      context.Context
	cancel   context.CancelFunc
	accepted chan qio.Stream
	reg      qio.Stream
	closed   atomic.Int32
	mu       sync.Mutex
	streams  []qio.Stream
}

func newDrainQUICConn() *drainQUICConn {
	ctx, cancel := context.WithCancel(context.Background())
	return &drainQUICConn{
		ctx: ctx, cancel: cancel, accepted: make(chan qio.Stream, 8),
		reg: &drainRegistrationStream{reader: bytes.NewReader([]byte{byte(wire.RegistrationAccepted)}), writer: &bytes.Buffer{}},
	}
}

func (c *drainQUICConn) TLSVersion() uint16        { return 0x0304 }
func (c *drainQUICConn) ALPN() string              { return wire.ALPN }
func (c *drainQUICConn) Exporter() ([]byte, error) { return make([]byte, 32), nil }
func (c *drainQUICConn) OpenStream(context.Context) (qio.Stream, error) {
	return c.reg, nil
}
func (c *drainQUICConn) AcceptStream(ctx context.Context) (qio.Stream, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case stream := <-c.accepted:
		return stream, nil
	}
}
func (c *drainQUICConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (c *drainQUICConn) SendDatagram([]byte) error { return nil }
func (c *drainQUICConn) MaxDatagramSize() int      { return 1200 }
func (c *drainQUICConn) Context() context.Context  { return c.ctx }
func (c *drainQUICConn) RemoteAddr() net.Addr      { return nil }
func (c *drainQUICConn) track(stream qio.Stream) {
	c.mu.Lock()
	c.streams = append(c.streams, stream)
	c.mu.Unlock()
}
func (c *drainQUICConn) CloseWithError(uint64, string) error {
	if c.closed.Add(1) != 1 {
		return nil
	}
	c.cancel()
	c.mu.Lock()
	streams := c.streams
	c.streams = nil
	c.mu.Unlock()
	for _, stream := range streams {
		_ = stream.Close()
	}
	return nil
}

func TestQUICDrainRejectsNewFlowsPreservesInflightAndTimesOut(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		name := "inflight finishes before deadline"
		if timeout {
			name = "deadline closes connection"
		}
		t.Run(name, func(t *testing.T) {
			rt, err := nwruntime.Load(testServiceKey, false)
			if err != nil {
				t.Fatal(err)
			}
			rt.ShutdownTimeout = 40 * time.Millisecond
			conn := newDrainQUICConn()
			creds, err := wire.NewCredentials(testServiceKey)
			if err != nil {
				t.Fatal(err)
			}
			tcpLocal, tcpRemote := net.Pipe()
			udpPeer := newBlockingUDPPeer()
			upstream := &stubUpstream{tcpPeer: tcpLocal, udpPeer: udpPeer}
			s := newSession(Config{SharedKey: testServiceKey, Upstream: upstream, DialQUIC: func(context.Context) (qio.Conn, error) {
				return conn, nil
			}}, creds, rt)
			target, _ := wire.NewIPTarget(netip.MustParseAddr("127.0.0.1"), 80)

			existingLocal, existingRemote := net.Pipe()
			existing := &stubQIOStream{Conn: existingLocal, id: 1}
			conn.track(existing)
			conn.accepted <- existing
			done := make(chan error, 1)
			go func() { done <- s.quicOnce(context.Background()) }()
			if err := wire.WriteFlowRequestWithMode(existingRemote, wire.FlowTCP, wire.UDPSocket, target); err != nil {
				select {
				case quitErr := <-done:
					t.Fatalf("write flow request: %v (quicOnce: %v)", err, quitErr)
				default:
					t.Fatal(err)
				}
			}
			if res, err := wire.ReadSetupResult(existingRemote); err != nil || res != wire.SetupReady {
				t.Fatalf("existing setup = %v, %v", res, err)
			}

			exhaustedLocal, exhaustedRemote := net.Pipe()
			exhausted := &stubQIOStream{Conn: exhaustedLocal, id: uint64(wire.MaxFlowID<<2) + 1}
			conn.track(exhausted)
			conn.accepted <- exhausted
			deadline := time.Now().Add(time.Second)
			for exhausted.closeCount.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if exhausted.closeCount.Load() == 0 {
				t.Fatal("exhausted business stream was not rejected")
			}
			_ = exhaustedRemote.Close()
			if !s.draining.Load() {
				t.Fatal("session not marked draining")
			}

			newLocal, newRemote := net.Pipe()
			newStream := &stubQIOStream{Conn: newLocal, id: 5}
			conn.track(newStream)
			conn.accepted <- newStream
			if conn.closed.Load() != 0 {
				t.Fatal("connection closed before drain window")
			}

			// An admitted TCP flow continues to carry payload after exhaustion.
			if _, err := existingRemote.Write([]byte("still alive")); err != nil {
				t.Fatal(err)
			}
			_ = tcpRemote.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, len("still alive"))
			if _, err := io.ReadFull(tcpRemote, buf); err != nil || string(buf) != "still alive" {
				t.Fatalf("existing flow payload = %q, %v", buf, err)
			}

			if !timeout {
				_ = existingRemote.Close()
			}
			select {
			case err := <-done:
				if !errors.Is(err, errQUICDrained) {
					t.Fatalf("quicOnce error = %v, want drained", err)
				}
			case <-time.After(time.Second):
				t.Fatal("quicOnce did not finish bounded drain")
			}
			if conn.closed.Load() == 0 {
				t.Fatal("connection was not recycled after drain")
			}
			if newStream.closeCount.Load() == 0 {
				t.Fatal("new stream was not rejected/closed")
			}
			if got := upstream.openUDPCalls.Load(); got != 0 {
				t.Fatalf("OpenUDP calls = %d, want no new flow after exhaustion", got)
			}
			_ = existingRemote.Close()
			_ = newRemote.Close()
			_ = tcpRemote.Close()
			_ = udpPeer.Close()
		})
	}
}
