package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/nw2/wire"
	nw3wire "github.com/ohmycggk/nowhere-go/wire"
)

type testUDPFlow struct {
	reads  chan []byte
	writes chan []byte
	done   chan struct{}
	once   sync.Once

	writeHook  func([]byte) (int, error)
	packetHook func([]byte) (bool, error)
}

func newTestUDPFlow() *testUDPFlow {
	return &testUDPFlow{reads: make(chan []byte, 16), writes: make(chan []byte, 16), done: make(chan struct{})}
}

func (f *testUDPFlow) Read(p []byte) (int, error) {
	select {
	case b := <-f.reads:
		return copy(p, b), nil
	case <-f.done:
		return 0, io.EOF
	}
}

func (f *testUDPFlow) Write(p []byte) (int, error) {
	if f.writeHook != nil {
		return f.writeHook(p)
	}
	select {
	case f.writes <- append([]byte(nil), p...):
		return len(p), nil
	case <-f.done:
		return 0, io.ErrClosedPipe
	}
}

func (f *testUDPFlow) WritePacket(p []byte) (bool, error) {
	if f.packetHook != nil {
		return f.packetHook(p)
	}
	n, err := f.Write(p)
	return err == nil && n == len(p), err
}

func (f *testUDPFlow) Close() error {
	f.once.Do(func() { close(f.done) })
	return nil
}

func (f *testUDPFlow) LocalAddr() net.Addr              { return testUDPAddr("local") }
func (f *testUDPFlow) RemoteAddr() net.Addr             { return testUDPAddr("remote") }
func (f *testUDPFlow) SetDeadline(time.Time) error      { return nil }
func (f *testUDPFlow) SetReadDeadline(time.Time) error  { return nil }
func (f *testUDPFlow) SetWriteDeadline(time.Time) error { return nil }

type testUDPAddr string

func (a testUDPAddr) Network() string { return "test" }
func (a testUDPAddr) String() string  { return string(a) }

type fakeNW3UDPClient struct {
	mu          sync.Mutex
	socketCalls int
	targetCalls int
	targets     []nw3wire.Target
	flows       []*testUDPFlow
	socketHook  func(context.Context) (net.Conn, error)
	targetHook  func(context.Context, nw3wire.Target) (net.Conn, error)
}

func (c *fakeNW3UDPClient) OpenUDP(ctx context.Context) (net.Conn, error) {
	c.mu.Lock()
	hook := c.socketHook
	c.mu.Unlock()
	if hook != nil {
		c.mu.Lock()
		c.socketCalls++
		c.mu.Unlock()
		return hook(ctx)
	}
	return c.recordFlow(nil)
}

func (c *fakeNW3UDPClient) OpenUDPTarget(ctx context.Context, target nw3wire.Target) (net.Conn, error) {
	c.mu.Lock()
	hook := c.targetHook
	c.mu.Unlock()
	if hook != nil {
		c.mu.Lock()
		c.targetCalls++
		c.mu.Unlock()
		return hook(ctx, target)
	}
	return c.recordFlow(&target)
}

func (c *fakeNW3UDPClient) recordFlow(target *nw3wire.Target) (net.Conn, error) {
	flow := newTestUDPFlow()
	c.mu.Lock()
	defer c.mu.Unlock()
	if target == nil {
		c.socketCalls++
	} else {
		c.targetCalls++
		if target.Port != 0 {
			c.targets = append(c.targets, *target)
		}
	}
	c.flows = append(c.flows, flow)
	return flow, nil
}

func (c *fakeNW3UDPClient) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.socketCalls, c.targetCalls
}

func (c *fakeNW3UDPClient) flow(index int) *testUDPFlow {
	c.mu.Lock()
	defer c.mu.Unlock()
	if index < 0 || index >= len(c.flows) {
		return nil
	}
	return c.flows[index]
}

type nw3UDPAssociationHarness struct {
	client    *fakeNW3UDPClient
	udp       *net.UDPConn
	control   net.Conn
	served    net.Conn
	done      chan error
	stopped   chan struct{}
	cancel    context.CancelFunc
	relayAddr *net.UDPAddr
}

func startNW3UDPAssociation(t *testing.T, mode nw3wire.UDPMode, idle time.Duration) *nw3UDPAssociationHarness {
	t.Helper()
	return startNW3UDPAssociationWithContext(t, context.Background(), mode, idle)
}

func startNW3UDPAssociationWithContext(t *testing.T, parent context.Context, mode nw3wire.UDPMode, idle time.Duration) *nw3UDPAssociationHarness {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, _ := ln.Accept()
		accepted <- conn
	}()
	control, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	served := <-accepted
	if served == nil {
		_ = control.Close()
		t.Fatal("accept failed")
	}
	ctx, cancel := context.WithCancel(parent)
	h := &nw3UDPAssociationHarness{
		client:  &fakeNW3UDPClient{},
		control: control,
		served:  served,
		done:    make(chan error, 1),
		stopped: make(chan struct{}),
		cancel:  cancel,
	}
	go func() {
		h.done <- serveNW3UDP(ctx, h.client, served, wire.Target{
			Type: wire.TargetTypeIPv4,
			Addr: netip.MustParseAddr("0.0.0.0"),
		}, mode, idle, newLogger(logNone))
		close(h.stopped)
	}()
	_ = control.SetReadDeadline(time.Now().Add(2 * time.Second))
	host, port, err := readTestSocksBind(control)
	if err != nil {
		_ = control.Close()
		_ = served.Close()
		t.Fatalf("read SOCKS bind reply: %v", err)
	}
	_ = control.SetReadDeadline(time.Time{})
	h.relayAddr = &net.UDPAddr{IP: net.ParseIP(host), Port: port}
	h.udp, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		_ = control.Close()
		_ = served.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		h.cancel()
		_ = h.udp.Close()
		_ = h.control.Close()
		select {
		case <-h.stopped:
		case <-time.After(time.Second):
			t.Error("serveNW3UDP did not stop after control close")
		}
		_ = h.served.Close()
	})
	return h
}

func readTestSocksBind(r io.Reader) (string, int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", 0, err
	}
	if hdr[0] != socksVer5 || hdr[1] != 0 {
		return "", 0, errors.New("SOCKS bind failed")
	}
	var host string
	switch hdr[3] {
	case socksAtypIPv4:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(buf[:4]).String()
		return host, int(buf[4])<<8 | int(buf[5]), nil
	case socksAtypIPv6:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(buf[:16]).String()
		return host, int(buf[16])<<8 | int(buf[17]), nil
	case socksAtypDomain:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return "", 0, err
		}
		buf := make([]byte, int(n[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		return string(buf[:len(buf)-2]), int(buf[len(buf)-2])<<8 | int(buf[len(buf)-1]), nil
	default:
		return "", 0, errors.New("invalid SOCKS bind ATYP")
	}
}

func (h *nw3UDPAssociationHarness) send(t *testing.T, from *net.UDPConn, target wire.Target, payload []byte) {
	t.Helper()
	pkt, err := encodeSocksUDP(target, payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := from.WriteToUDP(pkt, h.relayAddr); err != nil {
		t.Fatal(err)
	}
}

func (h *nw3UDPAssociationHarness) receive(t *testing.T) []byte {
	t.Helper()
	_ = h.udp.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, err := h.udp.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), buf[:n]...)
}

func waitForUDP(t *testing.T, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func testUDPTarget(t *testing.T, port int) wire.Target {
	t.Helper()
	target, err := wire.NewIPTarget(netip.MustParseAddr("127.0.0.1"), uint16(port))
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func TestCLIUDPBufPoolCoversMaxSOCKSFrame(t *testing.T) {
	for i := 0; i < 3; i++ {
		bp := cliUDPBufPool.Get().(*[]byte)
		if len(*bp) < 3+65535 || cap(*bp) < 3+65535 {
			t.Fatalf("pooled CLI UDP buffer len/cap = %d/%d, want at least %d", len(*bp), cap(*bp), 3+65535)
		}
		cliUDPBufPool.Put(bp)
	}
}

func TestServeNW3UDPSocketFirstLegalPacketPinsAndSharesFlow(t *testing.T) {
	h := startNW3UDPAssociation(t, nw3wire.UDPSocket, 0)
	other, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	target1 := testUDPTarget(t, 1001)
	target2 := testUDPTarget(t, 1002)

	// A malformed first packet from h.udp must not pin that source.
	if _, err := h.udp.WriteToUDP([]byte{0, 0, 1, 1, 127, 0, 0, 1, 0, 42}, h.relayAddr); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if socket, _ := h.client.counts(); socket != 0 {
		t.Fatalf("malformed packet opened %d flows", socket)
	}

	h.send(t, other, target1, []byte("one"))
	waitForUDP(t, "first socket Flow", func() bool { socket, _ := h.client.counts(); return socket == 1 })
	flow := h.client.flow(0)
	select {
	case got := <-flow.writes:
		want, _ := encodeSocksUDP(target1, []byte("one"))
		if !bytes.Equal(got, want[3:]) {
			t.Fatalf("Flow body = %x, want %x", got, want[3:])
		}
	case <-time.After(time.Second):
		t.Fatal("first upload missing")
	}

	// The original malformed source is no longer accepted.
	h.send(t, h.udp, target2, []byte("wrong-source"))
	select {
	case got := <-flow.writes:
		t.Fatalf("unpinned source uploaded %x", got)
	case <-time.After(30 * time.Millisecond):
	}

	// A second destination from the pinned source shares the same Flow.
	h.send(t, other, target2, []byte("two"))
	select {
	case got := <-flow.writes:
		want, _ := encodeSocksUDP(target2, []byte("two"))
		if !bytes.Equal(got, want[3:]) {
			t.Fatalf("second Flow body = %x, want %x", got, want[3:])
		}
	case <-time.After(time.Second):
		t.Fatal("second destination missing")
	}
	if socket, _ := h.client.counts(); socket != 1 {
		t.Fatalf("socket Flow count = %d, want 1", socket)
	}

	// Addressed downloads preserve the complete Domain Address||Payload body.
	source, _ := wire.NewDomainTarget("source.example", 5353)
	addr, _ := wire.EncodeTarget(source)
	body := append(append([]byte(nil), addr...), []byte("reply")...)
	flow.reads <- body
	_ = other.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 65535)
	n, err := other.Read(got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:n], append([]byte{0, 0, 0}, body...)) {
		t.Fatalf("SOCKS download = %x", got[:n])
	}
}

func TestServeNW3UDPSocketRebuildsAfterFlowEnd(t *testing.T) {
	h := startNW3UDPAssociation(t, nw3wire.UDPSocket, 0)
	target := testUDPTarget(t, 2001)
	h.send(t, h.udp, target, []byte("first"))
	waitForUDP(t, "first socket Flow", func() bool { socket, _ := h.client.counts(); return socket == 1 })
	first := h.client.flow(0)
	select {
	case <-first.writes:
	case <-time.After(time.Second):
		t.Fatal("first upload missing")
	}
	_ = first.Close()
	select {
	case <-first.done:
	case <-time.After(time.Second):
		t.Fatal("first Flow did not close")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		h.send(t, h.udp, target, []byte("second"))
		time.Sleep(10 * time.Millisecond)
		if socket, _ := h.client.counts(); socket == 2 {
			second := h.client.flow(1)
			select {
			case got := <-second.writes:
				if string(got[len(got)-len("second"):]) != "second" {
					t.Fatalf("rebuilt upload = %x", got)
				}
				return
			default:
			}
		}
	}
	t.Fatal("rebuilt Flow did not receive upload")
}

func TestServeNW3UDPSocketBidirectionalIdleRebuildsWithoutClosingAssociation(t *testing.T) {
	const idle = 400 * time.Millisecond
	h := startNW3UDPAssociation(t, nw3wire.UDPSocket, idle)
	target := testUDPTarget(t, 3001)
	h.send(t, h.udp, target, []byte("upload"))
	waitForUDP(t, "idle test Flow", func() bool { socket, _ := h.client.counts(); return socket == 1 })
	flow := h.client.flow(0)
	select {
	case <-flow.writes:
	case <-time.After(time.Second):
		t.Fatal("upload missing")
	}

	time.Sleep(idle / 2)
	body, _ := encodeSocksUDP(target, []byte("download"))
	flow.reads <- body[3:]
	_ = h.receive(t)
	time.Sleep(idle / 2)
	select {
	case <-flow.done:
		t.Fatal("download did not refresh Flow idle timeout")
	default:
	}
	select {
	case err := <-h.done:
		t.Fatalf("association ended with Flow: %v", err)
	default:
	}

	select {
	case <-flow.done:
	case <-time.After(2 * time.Second):
		t.Fatal("Flow did not expire after bidirectional inactivity")
	}
	h.send(t, h.udp, target, []byte("again"))
	waitForUDP(t, "Flow rebuilt after idle", func() bool { socket, _ := h.client.counts(); return socket == 2 })
}

func TestServeNW3UDPTargetModeKeepsPerDestinationBarePayloadFlows(t *testing.T) {
	h := startNW3UDPAssociation(t, nw3wire.UDPTarget, 0)
	target1 := testUDPTarget(t, 4001)
	target2, err := wire.NewDomainTarget("target.example", 4002)
	if err != nil {
		t.Fatal(err)
	}
	h.send(t, h.udp, target1, []byte("one"))
	waitForUDP(t, "first target Flow", func() bool { _, targets := h.client.counts(); return targets == 1 })
	first := h.client.flow(0)
	select {
	case got := <-first.writes:
		if string(got) != "one" {
			t.Fatalf("target upload = %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("first target upload missing")
	}
	h.send(t, h.udp, target1, []byte("two"))
	select {
	case got := <-first.writes:
		if string(got) != "two" {
			t.Fatalf("shared target upload = %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("shared target upload missing")
	}
	if _, targets := h.client.counts(); targets != 1 {
		t.Fatalf("same destination opened %d target Flows", targets)
	}
	h.send(t, h.udp, target1, nil)
	select {
	case got := <-first.writes:
		if len(got) != 0 {
			t.Fatalf("empty target upload = %x", got)
		}
	case <-time.After(time.Second):
		t.Fatal("empty target upload missing")
	}

	h.send(t, h.udp, target2, []byte("domain"))
	waitForUDP(t, "second target Flow", func() bool { _, targets := h.client.counts(); return targets == 2 })
	second := h.client.flow(1)
	select {
	case got := <-second.writes:
		if string(got) != "domain" {
			t.Fatalf("domain target upload = %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("domain target upload missing")
	}
	first.reads <- []byte{}
	want, _ := encodeSocksUDP(target1, nil)
	if got := h.receive(t); !bytes.Equal(got, want) {
		t.Fatalf("empty target reply = %x, want %x", got, want)
	}
	first.reads <- []byte("reply-one")
	want, _ = encodeSocksUDP(target1, []byte("reply-one"))
	if got := h.receive(t); !bytes.Equal(got, want) {
		t.Fatalf("target reply = %x, want %x", got, want)
	}
	second.reads <- []byte("reply-two")
	want, _ = encodeSocksUDP(target2, []byte("reply-two"))
	if got := h.receive(t); !bytes.Equal(got, want) {
		t.Fatalf("domain target reply = %x, want %x", got, want)
	}
}

func TestServeNW3UDPControlCancelsPendingOpen(t *testing.T) {
	h := startNW3UDPAssociation(t, nw3wire.UDPSocket, 0)
	started := make(chan struct{})
	canceled := make(chan struct{})
	h.client.mu.Lock()
	h.client.socketHook = func(ctx context.Context) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	}
	h.client.mu.Unlock()
	h.send(t, h.udp, testUDPTarget(t, 5001), []byte("open"))
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("OpenUDP did not start")
	}
	_ = h.control.Close()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("control EOF did not cancel pending OpenUDP")
	}
	select {
	case err := <-h.done:
		if err != nil {
			t.Fatalf("control EOF returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("serveNW3UDP hung in OpenUDP")
	}
}

func TestServeNW3UDPUnexpectedControlDataIsError(t *testing.T) {
	h := startNW3UDPAssociation(t, nw3wire.UDPSocket, 0)
	if _, err := h.control.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-h.done:
		if err == nil || err.Error() != "unexpected socks udp control data" {
			t.Fatalf("serve error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("unexpected control data did not end association")
	}
}

func TestServeNW3UDPControlShutdownClosesBlockedFlow(t *testing.T) {
	tests := []struct {
		name  string
		stop  func(*nw3UDPAssociationHarness) error
		check func(error) bool
	}{
		{
			name: "eof",
			stop: func(h *nw3UDPAssociationHarness) error { return h.control.Close() },
			check: func(err error) bool {
				return err == nil
			},
		},
		{
			name: "unexpected data",
			stop: func(h *nw3UDPAssociationHarness) error {
				_, err := h.control.Write([]byte{1})
				return err
			},
			check: func(err error) bool {
				return err != nil && err.Error() == "unexpected socks udp control data"
			},
		},
		{
			name: "parent cancellation",
			stop: func(h *nw3UDPAssociationHarness) error {
				h.cancel()
				return nil
			},
			check: func(err error) bool {
				return errors.Is(err, context.Canceled)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := startNW3UDPAssociation(t, nw3wire.UDPSocket, 0)
			flow := newTestUDPFlow()
			started := make(chan struct{})
			var startOnce sync.Once
			flow.writeHook = func([]byte) (int, error) {
				startOnce.Do(func() { close(started) })
				<-flow.done
				return 0, io.ErrClosedPipe
			}
			h.client.mu.Lock()
			h.client.socketHook = func(context.Context) (net.Conn, error) { return flow, nil }
			h.client.mu.Unlock()

			h.send(t, h.udp, testUDPTarget(t, 5101), []byte("blocked"))
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("Flow upload did not block")
			}
			if err := tt.stop(h); err != nil {
				t.Fatal(err)
			}
			select {
			case <-flow.done:
			case <-time.After(time.Second):
				t.Fatal("active Flow was not closed with the SOCKS control")
			}
			select {
			case err := <-h.done:
				if !tt.check(err) {
					t.Fatalf("serveNW3UDP error = %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("serveNW3UDP did not return after closing the blocked Flow")
			}
			select {
			case <-h.stopped:
			case <-time.After(time.Second):
				t.Fatal("serveNW3UDP deferred readers did not finish")
			}
		})
	}
}

func TestNW3UDPConsumedDropDoesNotRefreshIdle(t *testing.T) {
	conn := newTestUDPFlow()
	conn.packetHook = func([]byte) (bool, error) { return false, nil }
	flow := newNW3UDPFlow(conn, 80*time.Millisecond, nil)
	defer flow.close()
	flow.mu.Lock()
	last := flow.last
	flow.mu.Unlock()

	if err := writeNW3UDPPacket(flow, []byte("consumed")); err != nil {
		t.Fatal(err)
	}
	flow.mu.Lock()
	unchanged := flow.last.Equal(last)
	closed := flow.closed
	flow.mu.Unlock()
	if !unchanged {
		t.Fatal("consumed drop refreshed the Flow idle deadline")
	}
	if closed {
		t.Fatal("consumed drop retired the Flow")
	}
	select {
	case <-conn.done:
	case <-time.After(time.Second):
		t.Fatal("Flow did not expire after a consumed drop")
	}
}

func TestServeNW3UDPConsumedDropExpiresAndRebuilds(t *testing.T) {
	const idle = 150 * time.Millisecond
	h := startNW3UDPAssociation(t, nw3wire.UDPSocket, idle)
	target := testUDPTarget(t, 5201)
	dropped := make(chan struct{}, 1)
	h.client.mu.Lock()
	h.client.socketHook = func(context.Context) (net.Conn, error) {
		h.client.mu.Lock()
		defer h.client.mu.Unlock()
		flow := newTestUDPFlow()
		if len(h.client.flows) == 0 {
			flow.packetHook = func([]byte) (bool, error) {
				select {
				case dropped <- struct{}{}:
				default:
				}
				return false, nil
			}
		}
		h.client.flows = append(h.client.flows, flow)
		return flow, nil
	}
	h.client.mu.Unlock()

	h.send(t, h.udp, target, []byte("consumed"))
	select {
	case <-dropped:
	case <-time.After(time.Second):
		t.Fatal("consumed upload missing")
	}
	flow := h.client.flow(0)
	select {
	case <-flow.done:
	case <-time.After(time.Second):
		t.Fatal("Flow did not expire after a consumed drop")
	}
	h.send(t, h.udp, target, []byte("rebuilt"))
	waitForUDP(t, "Flow rebuild after consumed drop", func() bool {
		socket, _ := h.client.counts()
		return socket == 2
	})
	second := h.client.flow(1)
	select {
	case got := <-second.writes:
		if string(got[len(got)-len("rebuilt"):]) != "rebuilt" {
			t.Fatalf("rebuilt upload = %x", got)
		}
	case <-time.After(time.Second):
		t.Fatal("rebuilt Flow did not receive upload")
	}
}
