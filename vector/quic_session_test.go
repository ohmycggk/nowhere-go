package vector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/qio"
	"github.com/ohmycggk/nowhere-go/wire"
)

type quicSessionTestConn struct {
	ctx       context.Context
	cancel    context.CancelFunc
	opened    chan *quicSessionTestStream
	accepted  chan *quicSessionTestStream
	closed    chan struct{}
	closeOnce sync.Once
	codeMu    sync.Mutex
	closeCode uint64

	streamMu  sync.Mutex
	nextID    uint64
	streams   map[uint64]*quicSessionTestStream
	dials     atomic.Int32
	releases  atomic.Int32
	datagrams chan []byte
}

func newQUICSessionTestConn() *quicSessionTestConn {
	ctx, cancel := context.WithCancel(context.Background())
	return &quicSessionTestConn{
		ctx:       ctx,
		cancel:    cancel,
		opened:    make(chan *quicSessionTestStream, 16),
		accepted:  make(chan *quicSessionTestStream, 1),
		closed:    make(chan struct{}),
		streams:   make(map[uint64]*quicSessionTestStream),
		datagrams: make(chan []byte, 16),
	}
}

func (c *quicSessionTestConn) TLSVersion() uint16 { return tls.VersionTLS13 }
func (c *quicSessionTestConn) ALPN() string       { return wire.ALPN }
func (c *quicSessionTestConn) Exporter() ([]byte, error) {
	return make([]byte, wire.ExporterLen), nil
}
func (c *quicSessionTestConn) ReleasePreAuth() { c.releases.Add(1) }
func (c *quicSessionTestConn) Context() context.Context {
	return c.ctx
}
func (c *quicSessionTestConn) RemoteAddr() net.Addr { return addr("quic-test") }
func (c *quicSessionTestConn) MaxDatagramSize() int { return 1200 }
func (c *quicSessionTestConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case frame := <-c.datagrams:
		return frame, nil
	}
}
func (c *quicSessionTestConn) SendDatagram([]byte) error { return nil }
func (c *quicSessionTestConn) AcceptStream(ctx context.Context) (qio.Stream, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case st := <-c.accepted:
		return st, nil
	}
}
func (c *quicSessionTestConn) OpenStream(context.Context) (qio.Stream, error) {
	local, remote := net.Pipe()
	c.streamMu.Lock()
	id := c.nextID
	c.nextID += 4
	st := newQUICSessionTestStream(local, id)
	c.streams[id] = st
	c.streamMu.Unlock()
	server := newQUICSessionTestStream(remote, id)
	go func() {
		<-st.done
		c.streamMu.Lock()
		delete(c.streams, id)
		c.streamMu.Unlock()
		_ = server.Close()
	}()
	c.opened <- server
	return st, nil
}
func (c *quicSessionTestConn) serverStream() *quicSessionTestStream {
	local, remote := net.Pipe()
	st := newQUICSessionTestStream(remote, c.nextID+1)
	go func() {
		<-st.done
		_ = local.Close()
	}()
	return st
}
func (c *quicSessionTestConn) CloseWithError(code uint64, _ string) error {
	var first bool
	c.closeOnce.Do(func() {
		first = true
		c.codeMu.Lock()
		c.closeCode = code
		c.codeMu.Unlock()
		close(c.closed)
		c.cancel()
		c.streamMu.Lock()
		for _, st := range c.streams {
			_ = st.Conn.Close()
		}
		c.streamMu.Unlock()
	})
	if first {
		return nil
	}
	return nil
}
func (c *quicSessionTestConn) reasonCode() uint64 {
	c.codeMu.Lock()
	defer c.codeMu.Unlock()
	return c.closeCode
}
func (c *quicSessionTestConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

type quicSessionTestStream struct {
	net.Conn
	id        uint64
	done      chan struct{}
	closeOnce sync.Once
	writes    atomic.Int32
}

func newQUICSessionTestStream(conn net.Conn, id uint64) *quicSessionTestStream {
	return &quicSessionTestStream{Conn: conn, id: id, done: make(chan struct{})}
}
func (s *quicSessionTestStream) ID() uint64 { return s.id }
func (s *quicSessionTestStream) Write(p []byte) (int, error) {
	s.writes.Add(1)
	return s.Conn.Write(p)
}
func (s *quicSessionTestStream) CloseWrite() error {
	return nil
}
func (s *quicSessionTestStream) Close() error {
	err := s.Conn.Close()
	s.closeOnce.Do(func() { close(s.done) })
	return err
}

func newQUICSessionTestClient(t *testing.T, conn *quicSessionTestConn) *Client {
	t.Helper()
	cfg := vectorQUICTestConfig(wire.UDPSocket)
	cfg.DialQUIC = func(context.Context) (qio.Conn, error) {
		conn.dials.Add(1)
		return conn, nil
	}
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client.rt.FlowSetupTimeout = 2 * time.Second
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func quicSessionTestTarget(t *testing.T) wire.Target {
	t.Helper()
	target, err := wire.NewIPTarget(netip.MustParseAddr("127.0.0.1"), 443)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func quicSessionTestOpened(t *testing.T, conn *quicSessionTestConn) *quicSessionTestStream {
	t.Helper()
	select {
	case st := <-conn.opened:
		return st
	case <-time.After(time.Second):
		t.Fatal("client did not open a QUIC stream")
		return nil
	}
}

func quicSessionTestReadFirst(t *testing.T, client *Client, conn *quicSessionTestConn, want wire.FlowKind) (*quicSessionTestStream, *bufio.Reader) {
	t.Helper()
	st := quicSessionTestOpened(t, conn)
	br := bufio.NewReader(st)
	if _, err := wire.ReadAuthFrame(br, client.creds, wire.AuthQUIC, wire.Exporter{}); err != nil {
		t.Fatalf("ReadAuthFrame: %v", err)
	}
	kind, _, ok, err := wire.ReadFlowRequestWithMode(br, wire.UDPSocket)
	if err != nil || !ok || kind != want {
		t.Fatalf("first FlowRequest = %v, %v, %v; want %v", kind, ok, err, want)
	}
	return st, br
}

func quicSessionTestReadNext(t *testing.T, conn *quicSessionTestConn, want wire.FlowKind) (*quicSessionTestStream, *bufio.Reader) {
	t.Helper()
	st := quicSessionTestOpened(t, conn)
	br := bufio.NewReader(st)
	kind, _, ok, err := wire.ReadFlowRequestWithMode(br, wire.UDPSocket)
	if err != nil || !ok || kind != want {
		t.Fatalf("later FlowRequest = %v, %v, %v; want %v", kind, ok, err, want)
	}
	return st, br
}

func quicSessionTestResult(t *testing.T, st *quicSessionTestStream, result wire.SetupResult) {
	t.Helper()
	if err := wire.WriteSetupResult(st, result); err != nil {
		t.Fatalf("WriteSetupResult: %v", err)
	}
}

func quicSessionTestCached(t *testing.T, client *Client) *quicSession {
	t.Helper()
	client.mu.Lock()
	defer client.mu.Unlock()
	return client.quicSess
}

func quicSessionTestClosed(t *testing.T, conn *quicSessionTestConn) {
	t.Helper()
	select {
	case <-conn.closed:
	case <-time.After(time.Second):
		t.Fatal("QUIC connection was not closed")
	}
}

func TestQUICConcurrentColdPipelinesAndRejectedFirstConfirms(t *testing.T) {
	conn := newQUICSessionTestConn()
	client := newQUICSessionTestClient(t, conn)
	target := quicSessionTestTarget(t)
	firstDone := make(chan error, 1)
	go func() {
		_, err := client.OpenTCP(context.Background(), target)
		firstDone <- err
	}()
	first, _ := quicSessionTestReadFirst(t, client, conn, wire.FlowTCP)

	secondDone := make(chan error, 1)
	go func() {
		_, err := client.OpenTCP(context.Background(), target)
		secondDone <- err
	}()
	// The second request must be written before the first receives a result.
	second, _ := quicSessionTestReadNext(t, conn, wire.FlowTCP)
	quicSessionTestResult(t, first, wire.SetupFlowLimit)
	quicSessionTestResult(t, second, wire.SetupReady)
	if err := <-firstDone; err == nil {
		t.Fatal("rejected first flow unexpectedly succeeded")
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("second flow: %v", err)
	}
	if conn.dials.Load() != 1 {
		t.Fatalf("dialed %d connections, want 1", conn.dials.Load())
	}
	if got := conn.releases.Load(); got != 1 {
		t.Fatalf("ReleasePreAuth called %d times, want 1", got)
	}
	if quicSessionTestCached(t, client) == nil {
		t.Fatal("rejected first flow discarded the confirmed session")
	}
}

func TestQUICUnconfirmedLastExitClosesAndClearsSession(t *testing.T) {
	conn := newQUICSessionTestConn()
	client := newQUICSessionTestClient(t, conn)
	target := quicSessionTestTarget(t)
	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel1()
	defer cancel2()
	firstDone := make(chan error, 1)
	go func() {
		_, err := client.OpenUDP(ctx1)
		firstDone <- err
	}()
	quicSessionTestReadFirst(t, client, conn, wire.FlowUDP)
	secondDone := make(chan error, 1)
	go func() {
		_, err := client.OpenTCP(ctx2, target)
		secondDone <- err
	}()
	quicSessionTestReadNext(t, conn, wire.FlowTCP)

	cancel1()
	if err := <-firstDone; err == nil {
		t.Fatal("cancelled first flow succeeded")
	}
	if conn.isClosed() {
		t.Fatal("first cancellation closed a session with another setup in flight")
	}
	cancel2()
	if err := <-secondDone; err == nil {
		t.Fatal("cancelled second flow succeeded")
	}
	quicSessionTestClosed(t, conn)
	if quicSessionTestCached(t, client) != nil {
		t.Fatal("last unconfirmed exit retained the session cache")
	}
	if got := conn.releases.Load(); got != 0 {
		t.Fatalf("unconfirmed session released pre-auth %d times", got)
	}
}

func TestQUICConfirmedSingleFlowTimeoutKeepsConnection(t *testing.T) {
	conn := newQUICSessionTestConn()
	client := newQUICSessionTestClient(t, conn)
	target := quicSessionTestTarget(t)
	activeCh := make(chan net.Conn, 1)
	openErr := make(chan error, 1)
	go func() {
		st, err := client.OpenTCP(context.Background(), target)
		if err != nil {
			openErr <- err
			return
		}
		activeCh <- st
	}()
	first, _ := quicSessionTestReadFirst(t, client, conn, wire.FlowTCP)
	quicSessionTestResult(t, first, wire.SetupReady)
	var active net.Conn
	select {
	case active = <-activeCh:
	case err := <-openErr:
		t.Fatal(err)
	case <-time.After(time.Second):
		t.Fatal("initial TCP flow did not open")
	}
	defer active.Close()
	cached := quicSessionTestCached(t, client)
	if cached == nil {
		t.Fatal("confirmed session was not cached")
	}
	client.rt.FlowSetupTimeout = 100 * time.Millisecond
	if _, err := client.OpenUDP(context.Background()); err == nil {
		t.Fatal("UDP setup succeeded without READY")
	}
	if conn.isClosed() {
		t.Fatal("confirmed single-flow timeout closed the connection")
	}
	if quicSessionTestCached(t, client) != cached {
		t.Fatal("confirmed single-flow timeout replaced the cached session")
	}
	client.mu.Lock()
	confirmed := cached.confirmed
	client.mu.Unlock()
	if !confirmed {
		t.Fatal("session lost confirmation after a later timeout")
	}
	if got := reflect.ValueOf(cached.router).Elem().FieldByName("tab").Len(); got != 0 {
		t.Fatalf("timed-out UDP retained %d routes", got)
	}
	readDone := make(chan error, 1)
	go func() {
		var b [1]byte
		_, err := io.ReadFull(active, b[:])
		if err == nil && b[0] != 42 {
			err = errors.New("unexpected active-flow byte")
		}
		readDone <- err
	}()
	if _, err := first.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("active TCP flow after later timeout: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("active TCP flow stalled after later timeout")
	}
}

func TestQUICRejectedUDPReleasesRouteAndReusesSession(t *testing.T) {
	conn := newQUICSessionTestConn()
	client := newQUICSessionTestClient(t, conn)
	rejectedDone := make(chan error, 1)
	go func() {
		_, err := client.OpenUDP(context.Background())
		rejectedDone <- err
	}()
	first, _ := quicSessionTestReadFirst(t, client, conn, wire.FlowUDP)
	quicSessionTestResult(t, first, wire.SetupDialFailed)
	if err := <-rejectedDone; err == nil {
		t.Fatal("rejected UDP setup succeeded")
	}
	cached := quicSessionTestCached(t, client)
	if cached == nil {
		t.Fatal("rejection did not retain the authenticated session")
	}
	if got := reflect.ValueOf(cached.router).Elem().FieldByName("tab").Len(); got != 0 {
		t.Fatalf("rejected UDP retained %d routes", got)
	}

	nextDone := make(chan error, 1)
	go func() {
		st, err := client.OpenUDP(context.Background())
		if err == nil {
			_ = st.Close()
		}
		nextDone <- err
	}()
	next, _ := quicSessionTestReadNext(t, conn, wire.FlowUDP)
	quicSessionTestResult(t, next, wire.SetupReady)
	if err := <-nextDone; err != nil {
		t.Fatalf("reused UDP flow: %v", err)
	}
	if conn.dials.Load() != 1 || quicSessionTestCached(t, client) != cached {
		t.Fatal("post-rejection flow did not reuse the confirmed session")
	}
}

func TestQUICStaleColdOpenCannotCloseReplacementReservation(t *testing.T) {
	client := &Client{}
	oldSess := &quicSession{}
	oldOpening := make(chan struct{})
	client.openingS = oldSess
	client.opening = oldOpening
	client.finishOpening(oldSess, oldOpening)
	select {
	case <-oldOpening:
	default:
		t.Fatal("finished cold open did not release its waiters")
	}

	replacement := make(chan struct{})
	client.opening = replacement
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client.finishOpening(oldSess, oldOpening)
		}()
	}
	wg.Wait()
	select {
	case <-replacement:
		t.Fatal("stale cold open closed the replacement reservation")
	default:
	}
	client.finishOpening(nil, replacement)
	select {
	case <-replacement:
	default:
		t.Fatal("current cold open did not release its waiters")
	}
}

func TestQUICCloseMarksColdSessionClosedBeforePublish(t *testing.T) {
	conn := newQUICSessionTestConn()
	client := newQUICSessionTestClient(t, conn)
	sess := &quicSession{conn: conn, streams: make(map[uint64]qio.Stream)}
	client.openingS = sess
	client.opening = make(chan struct{})
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if !sess.closed {
		t.Fatal("Close left the cold session publishable")
	}
	if client.publishQUIC(sess) {
		t.Fatal("closed cold session was published")
	}
}

func TestQUICInvalidResultDoesNotConfirmAndLastExitCloses(t *testing.T) {
	conn := newQUICSessionTestConn()
	client := newQUICSessionTestClient(t, conn)
	done := make(chan error, 1)
	go func() {
		_, err := client.OpenTCP(context.Background(), quicSessionTestTarget(t))
		done <- err
	}()
	first, _ := quicSessionTestReadFirst(t, client, conn, wire.FlowTCP)
	if _, err := first.Write([]byte{255}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("invalid setup result succeeded")
	}
	quicSessionTestClosed(t, conn)
	if conn.releases.Load() != 0 || quicSessionTestCached(t, client) != nil {
		t.Fatal("invalid result confirmed or retained the session")
	}
}

func TestQUICUDPRegistersRouteBeforeFlowRequest(t *testing.T) {
	conn := newQUICSessionTestConn()
	client := newQUICSessionTestClient(t, conn)
	type openResult struct {
		conn net.Conn
		err  error
	}
	done := make(chan openResult, 1)
	go func() {
		st, err := client.OpenUDP(context.Background())
		done <- openResult{conn: st, err: err}
	}()
	first, _ := quicSessionTestReadFirst(t, client, conn, wire.FlowUDP)
	id, err := wire.UDPFlowID(first.ID(), false)
	if err != nil {
		t.Fatal(err)
	}

	// The route must already exist once the request is visible to the portal.
	// Deliver a valid datagram before READY and prove it survives setup, without
	// inspecting the router's private state.
	want := vectorAddressedPacket([]byte("early datagram"))
	frame, err := wire.EncodeData(id, want)
	if err != nil {
		t.Fatal(err)
	}
	conn.datagrams <- frame
	quicSessionTestResult(t, first, wire.SetupReady)
	var opened openResult
	select {
	case opened = <-done:
	case <-time.After(time.Second):
		t.Fatal("OpenUDP did not complete after READY")
	}
	if opened.err != nil {
		t.Fatalf("OpenUDP: %v", opened.err)
	}
	defer opened.conn.Close()
	if quicSessionTestCached(t, client) == nil {
		t.Fatal("session was not published with the request")
	}

	type readResult struct {
		buf []byte
		err error
	}
	readDone := make(chan readResult, 1)
	go func() {
		buf := make([]byte, len(want))
		n, err := opened.conn.Read(buf)
		readDone <- readResult{buf: buf[:n], err: err}
	}()
	select {
	case got := <-readDone:
		if got.err != nil || !bytes.Equal(got.buf, want) {
			t.Fatalf("early Read = %q, %v; want %q", got.buf, got.err, want)
		}
	case <-time.After(time.Second):
		t.Fatal("datagram sent before READY was lost")
	}
}

func TestQUICServerInitiatedStreamClosesAuthenticatedConnection(t *testing.T) {
	conn := newQUICSessionTestConn()
	client := newQUICSessionTestClient(t, conn)
	done := make(chan error, 1)
	go func() {
		st, err := client.OpenTCP(context.Background(), quicSessionTestTarget(t))
		if err == nil {
			defer st.Close()
		}
		done <- err
	}()
	first, _ := quicSessionTestReadFirst(t, client, conn, wire.FlowTCP)
	quicSessionTestResult(t, first, wire.SetupReady)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	conn.accepted <- conn.serverStream()
	quicSessionTestClosed(t, conn)
	if got := conn.reasonCode(); got != 1 {
		t.Fatalf("role violation close code = %d, want 1", got)
	}
}

func TestQUICTransportCloseUnblocksActiveTCPRead(t *testing.T) {
	conn := newQUICSessionTestConn()
	client := newQUICSessionTestClient(t, conn)
	active := make(chan net.Conn, 1)
	go func() {
		st, err := client.OpenTCP(context.Background(), quicSessionTestTarget(t))
		if err == nil {
			active <- st
		}
	}()
	first, _ := quicSessionTestReadFirst(t, client, conn, wire.FlowTCP)
	quicSessionTestResult(t, first, wire.SetupReady)
	var st net.Conn
	select {
	case st = <-active:
	case <-time.After(time.Second):
		t.Fatal("TCP flow did not open")
	}
	defer st.Close()
	readDone := make(chan error, 1)
	go func() {
		_, err := st.Read(make([]byte, 1))
		readDone <- err
	}()
	if err := conn.CloseWithError(9, "peer closed"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("active TCP read returned no error after transport close")
		}
	case <-time.After(time.Second):
		t.Fatal("transport close did not unblock active TCP read")
	}
}
