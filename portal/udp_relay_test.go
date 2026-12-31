package portal

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/dgram"
	"github.com/ohmycggk/nowhere-go/flowio"
	"github.com/ohmycggk/nowhere-go/morph"
	"github.com/ohmycggk/nowhere-go/qio"
	"github.com/ohmycggk/nowhere-go/wire"
)

type relayQIOConn struct {
	max     int
	in      chan []byte
	sent    chan []byte
	sendErr error
}

func (c *relayQIOConn) TLSVersion() uint16        { return 0x0304 }
func (c *relayQIOConn) ALPN() string              { return wire.ALPN }
func (c *relayQIOConn) Exporter() ([]byte, error) { return make([]byte, 32), nil }
func (c *relayQIOConn) AcceptStream(context.Context) (qio.Stream, error) {
	return nil, errors.New("unused")
}
func (c *relayQIOConn) OpenStream(context.Context) (qio.Stream, error) {
	return nil, errors.New("unused")
}
func (c *relayQIOConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case b, ok := <-c.in:
		if !ok {
			return nil, io.EOF
		}
		return b, nil
	}
}
func (c *relayQIOConn) SendDatagram(b []byte) error {
	if c.sendErr != nil {
		return c.sendErr
	}
	if c.sent != nil {
		c.sent <- append([]byte(nil), b...)
	}
	return nil
}
func (c *relayQIOConn) MaxDatagramSize() int                { return c.max }
func (c *relayQIOConn) CloseWithError(uint64, string) error { return nil }
func (c *relayQIOConn) Context() context.Context            { return context.Background() }
func (c *relayQIOConn) RemoteAddr() net.Addr                { return nil }

type readyGateWriter struct {
	dst     io.Writer
	started chan struct{}
	release chan struct{}
	once    sync.Once
	err     error
}

func (w *readyGateWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.started) })
	if w.release != nil {
		<-w.release
	}
	if w.err != nil {
		return 0, w.err
	}
	return w.dst.Write(p)
}

func TestPortalRegistersBeforeReadyAndRollsBack(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail bool
	}{
		{name: "ready"},
		{name: "ready write failure", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := newBlockingUDPConn()
			qconn := &relayQIOConn{max: 1200, in: make(chan []byte, 1)}
			router := dgram.NewRouter(qconn, 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go router.Run(ctx)
			srv, err := New(Config{
				SharedKey: "0123456789abcdef0123456789abcdef",
				TLS:       &tls.Config{Certificates: []tls.Certificate{testCert(t)}},
				Upstream:  stubPortalUpstream{open: peer},
			})
			if err != nil {
				t.Fatal(err)
			}
			local, remote := net.Pipe()
			defer remote.Close()
			writer := &readyGateWriter{dst: local, started: make(chan struct{}), release: make(chan struct{})}
			if tc.fail {
				writer.err = errors.New("ready write failed")
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				srv.serveFlow(ctx, wire.FlowUDP, wire.Target{}, &pipe{Reader: local, write: writer, closer: local}, router, 0, true)
			}()
			select {
			case <-writer.started:
			case <-time.After(time.Second):
				t.Fatal("Portal did not attempt READY")
			}
			if !tc.fail {
				frames, _ := wire.EncodePacket(1, 1, []byte("early"), 1200)
				for _, frame := range frames {
					qconn.in <- frame
				}
			}
			close(writer.release)
			if tc.fail {
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("serveFlow hung after READY write failure")
				}
				if got := reflect.ValueOf(router).Elem().FieldByName("tab").Len(); got != 0 {
					t.Fatalf("routes after rollback = %d, want 0", got)
				}
				return
			}
			if res, err := wire.ReadSetupResult(remote); err != nil || res != wire.SetupReady {
				t.Fatalf("ReadSetupResult = %v, %v", res, err)
			}
			select {
			case got := <-peer.writes:
				if string(got) != "early" {
					t.Fatalf("peer got %q, want early", got)
				}
			case <-time.After(time.Second):
				t.Fatal("datagram sent before READY was lost")
			}
			_ = remote.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("serveFlow did not finish")
			}
		})
	}
}

type scriptedUDPConn struct {
	reads    chan []byte
	writes   chan []byte
	closed   chan struct{}
	once     sync.Once
	writeErr error
}

func newScriptedUDPConn() *scriptedUDPConn {
	return &scriptedUDPConn{
		reads:  make(chan []byte, 8),
		writes: make(chan []byte, 8),
		closed: make(chan struct{}),
	}
}

func (c *scriptedUDPConn) Read(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case b := <-c.reads:
		return copy(p, b), nil
	}
}

func (c *scriptedUDPConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case c.writes <- append([]byte(nil), p...):
		return len(p), nil
	}
}

func (c *scriptedUDPConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}
func (c *scriptedUDPConn) LocalAddr() net.Addr              { return nil }
func (c *scriptedUDPConn) RemoteAddr() net.Addr             { return nil }
func (c *scriptedUDPConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptedUDPConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptedUDPConn) SetWriteDeadline(time.Time) error { return nil }

func TestRelayQUICDropsFragmentLimitButTransportErrorIsFatal(t *testing.T) {
	t.Run("fragment limit drops only current packet", func(t *testing.T) {
		qconn := &relayQIOConn{max: 13, sent: make(chan []byte, 8)}
		router := dgram.NewRouter(qconn, 0)
		flow := router.Register(11)
		peer := newScriptedUDPConn()
		local, remote := net.Pipe()
		defer remote.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			relayQUICUDP(router, flow, &pipe{Reader: local, write: local, closer: local}, peer, nil, nil, 0)
		}()
		peer.reads <- bytes.Repeat([]byte("x"), 300)
		peer.reads <- []byte("ok")
		select {
		case frame := <-qconn.sent:
			d, err := wire.DecodeDatagram(frame)
			if err != nil || string(d.Payload) != "ok" {
				t.Fatalf("sent datagram = %q, %v", d.Payload, err)
			}
		case <-time.After(time.Second):
			t.Fatal("relay did not continue after fragment-limit drop")
		}
		select {
		case <-done:
			t.Fatal("relay terminated after fragment-limit drop")
		default:
		}
		_ = remote.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("relay did not finish after control close")
		}
	})

	t.Run("transport send error terminates", func(t *testing.T) {
		transportErr := errors.New("send failed")
		qconn := &relayQIOConn{max: 1200, sendErr: transportErr}
		router := dgram.NewRouter(qconn, 0)
		flow := router.Register(11)
		peer := newScriptedUDPConn()
		local, remote := net.Pipe()
		defer remote.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			relayQUICUDP(router, flow, &pipe{Reader: local, write: local, closer: local}, peer, nil, nil, 0)
		}()
		peer.reads <- []byte("x")
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("relay did not terminate on transport send error")
		}
	})

	t.Run("upstream write error terminates", func(t *testing.T) {
		qconn := &relayQIOConn{max: 1200}
		router := dgram.NewRouter(qconn, 0)
		flow := router.Register(11)
		peer := newScriptedUDPConn()
		peer.writeErr = errors.New("upstream write failed")
		local, remote := net.Pipe()
		defer remote.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			relayQUICUDP(router, flow, &pipe{Reader: local, write: local, closer: local}, peer, nil, nil, 0)
		}()
		flow.C <- []byte("x")
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("relay did not terminate on upstream write error")
		}
	})
}

type consumedDropUDPConn struct {
	closed    chan struct{}
	dropped   chan struct{}
	closeOnce sync.Once
	dropOnce  sync.Once
}

func newConsumedDropUDPConn() *consumedDropUDPConn {
	return &consumedDropUDPConn{closed: make(chan struct{}), dropped: make(chan struct{})}
}

func (c *consumedDropUDPConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}

func (c *consumedDropUDPConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *consumedDropUDPConn) WritePacket([]byte) (bool, error) {
	c.dropOnce.Do(func() { close(c.dropped) })
	return false, nil
}
func (c *consumedDropUDPConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}
func (c *consumedDropUDPConn) LocalAddr() net.Addr              { return nil }
func (c *consumedDropUDPConn) RemoteAddr() net.Addr             { return nil }
func (c *consumedDropUDPConn) SetDeadline(time.Time) error      { return nil }
func (c *consumedDropUDPConn) SetReadDeadline(time.Time) error  { return nil }
func (c *consumedDropUDPConn) SetWriteDeadline(time.Time) error { return nil }

func TestRelayConsumedDropDoesNotRefreshIdle(t *testing.T) {
	for _, tc := range []string{"uot", "quic"} {
		t.Run(tc, func(t *testing.T) {
			const idle = 500 * time.Millisecond
			peer := newConsumedDropUDPConn()
			local, remote := net.Pipe()
			defer remote.Close()
			done := make(chan struct{})
			var flow *dgram.Flow
			if tc == "uot" {
				go func() {
					defer close(done)
					relayUoT(&pipe{Reader: local, write: local, closer: local}, peer, nil, nil, idle)
				}()
			} else {
				router := dgram.NewRouter(&relayQIOConn{max: 1200}, 0)
				flow = router.Register(11)
				go func() {
					defer close(done)
					relayQUICUDP(router, flow, &pipe{Reader: local, write: local, closer: local}, peer, nil, nil, idle)
				}()
			}

			// Consume a drop well into the idle period. A mistaken refresh would
			// keep the flow alive for another full period after this point.
			time.Sleep(300 * time.Millisecond)
			if tc == "uot" {
				if err := wire.WriteUoT(remote, []byte("drop")); err != nil {
					t.Fatal(err)
				}
			} else {
				flow.C <- []byte("drop")
			}
			select {
			case <-peer.dropped:
			case <-time.After(time.Second):
				t.Fatal("relay did not consume the packet")
			}
			select {
			case <-done:
				t.Fatal("relay terminated immediately on a consumed drop")
			default:
			}
			select {
			case <-done:
			case <-time.After(300 * time.Millisecond):
				t.Fatal("consumed drop refreshed the idle timer")
			}
		})
	}
}

func TestUDPIdleRefreshHelper(t *testing.T) {
	expired := make(chan struct{})
	watch := newUDPIdle(200*time.Millisecond, func() { close(expired) })
	defer watch.close()
	time.Sleep(100 * time.Millisecond)
	watch.touch()
	time.Sleep(150 * time.Millisecond)
	select {
	case <-expired:
		t.Fatal("idle timer did not refresh")
	default:
	}
	select {
	case <-expired:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("idle timer did not expire after refresh")
	}
}

func TestRelayUoTBidirectionalIdleRefresh(t *testing.T) {
	for _, direction := range []string{"upload", "download"} {
		t.Run(direction, func(t *testing.T) {
			peer := newScriptedUDPConn()
			local, remote := net.Pipe()
			defer remote.Close()
			const idle = 200 * time.Millisecond
			done := make(chan struct{})
			go func() {
				defer close(done)
				relayUoT(&pipe{Reader: local, write: local, closer: local}, peer, nil, nil, idle)
			}()
			time.Sleep(100 * time.Millisecond)
			if direction == "upload" {
				if err := wire.WriteUoT(remote, []byte("ping")); err != nil {
					t.Fatal(err)
				}
				select {
				case got := <-peer.writes:
					if string(got) != "ping" {
						t.Fatalf("peer got %q", got)
					}
				case <-time.After(time.Second):
					t.Fatal("upload was not forwarded")
				}
			} else {
				peer.reads <- []byte("pong")
				if pkt, err := wire.ReadUoT(remote); err != nil || string(pkt) != "pong" {
					t.Fatalf("download = %q, %v", pkt, err)
				}
			}
			time.Sleep(100 * time.Millisecond)
			select {
			case <-done:
				t.Fatal("flow expired less than one idle period after activity")
			default:
			}
			select {
			case <-done:
			case <-time.After(400 * time.Millisecond):
				t.Fatal("flow did not expire after bidirectional inactivity")
			}
		})
	}
}

func limiterTokens(l *flowio.Limiter) float64 {
	return reflect.ValueOf(l).Elem().FieldByName("tokens").Float()
}

func TestRelayUoTPairLimiterDirectionAndBodyAccounting(t *testing.T) {
	leftLocal, leftRemote := net.Pipe()
	rightLocal, rightRemote := net.Pipe()
	defer leftRemote.Close()
	defer rightRemote.Close()
	up := flowio.NewMbps(1)
	down := flowio.NewMbps(1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		relayUoTPair(
			&pipe{Reader: leftLocal, write: leftLocal, closer: leftLocal},
			&pipe{Reader: rightLocal, write: rightLocal, closer: rightLocal},
			up, down, false, 0,
		)
	}()
	body := bytes.Repeat([]byte("x"), 60000)
	readDone := make(chan error, 1)
	go func() {
		pkt, err := wire.ReadUoT(rightRemote)
		if err == nil && !bytes.Equal(pkt, body) {
			err = errors.New("right side received wrong body")
		}
		readDone <- err
	}()
	if err := wire.WriteUoT(leftRemote, body); err != nil {
		t.Fatal(err)
	}
	if err := <-readDone; err != nil {
		t.Fatal(err)
	}
	if delta := limiterTokens(down) - limiterTokens(up); delta < 59000 {
		t.Fatalf("upload limiter delta = %.0f (up=%.0f down=%.0f), want about %d", delta, limiterTokens(up), limiterTokens(down), len(body))
	}
	_ = leftRemote.Close()
	_ = rightRemote.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relayUoTPair did not finish")
	}
}

func TestBridgeUDPLimiterDirectionAndBodyAccounting(t *testing.T) {
	fromConn := &relayQIOConn{max: 70000}
	toConn := &relayQIOConn{max: 70000, sent: make(chan []byte, 1)}
	from := dgram.NewRouter(fromConn, 0)
	to := dgram.NewRouter(toConn, 0)
	left := from.Register(1)
	right := to.Register(2)
	fromLocal, fromRemote := net.Pipe()
	toLocal, toRemote := net.Pipe()
	defer fromRemote.Close()
	defer toRemote.Close()
	up := flowio.NewMbps(1)
	down := flowio.NewMbps(1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		bridgeUDP(from, left, &pipe{Reader: fromLocal, write: fromLocal, closer: fromLocal}, to, right, &pipe{Reader: toLocal, write: toLocal, closer: toLocal}, up, down, false, 0)
	}()
	body := bytes.Repeat([]byte("x"), 60000)
	left.C <- body
	select {
	case frame := <-toConn.sent:
		d, err := wire.DecodeDatagram(frame)
		if err != nil || !bytes.Equal(d.Payload, body) {
			t.Fatalf("bridge payload length = %d, err = %v", len(d.Payload), err)
		}
	case <-time.After(time.Second):
		t.Fatal("bridge did not forward upload")
	}
	if delta := limiterTokens(down) - limiterTokens(up); delta < 59000 {
		t.Fatalf("upload limiter delta = %.0f, want about %d", delta, len(body))
	}
	_ = fromRemote.Close()
	_ = toRemote.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("bridgeUDP did not finish")
	}
}

func TestPortalRejectsInvalidUDPMode(t *testing.T) {
	_, err := New(Config{
		SharedKey:   "0123456789abcdef0123456789abcdef",
		MorphCipher: morph.CipherChaCha,
		MorphGrade:  morph.GradeFull,
		TLS:         &tls.Config{Certificates: []tls.Certificate{testCert(t)}},
		Upstream:    stubPortalUpstream{},
		UDPMode:     wire.UDPMode(8),
	})
	if err == nil || err.Error() != "udp must be socket or target" {
		t.Fatalf("New invalid UDPMode error = %v", err)
	}
}
