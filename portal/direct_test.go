package portal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/wire"
)

type fakeDirectResolver struct {
	mu        sync.Mutex
	addrs     map[string][]net.IPAddr
	errs      map[string]error
	calls     map[string]int
	deadlines map[string][]time.Time
}

func newFakeDirectResolver() *fakeDirectResolver {
	return &fakeDirectResolver{
		addrs:     make(map[string][]net.IPAddr),
		errs:      make(map[string]error),
		calls:     make(map[string]int),
		deadlines: make(map[string][]time.Time),
	}
}

func (r *fakeDirectResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls[host]++
	deadline, _ := ctx.Deadline()
	r.deadlines[host] = append(r.deadlines[host], deadline)
	key := strings.ToLower(host)
	if err := r.errs[key]; err != nil {
		return nil, err
	}
	return append([]net.IPAddr(nil), r.addrs[key]...), nil
}

func (r *fakeDirectResolver) setAddrs(host string, addrs ...net.IPAddr) {
	r.mu.Lock()
	r.addrs[strings.ToLower(host)] = append([]net.IPAddr(nil), addrs...)
	r.mu.Unlock()
}

func (r *fakeDirectResolver) setErr(host string, err error) {
	r.mu.Lock()
	r.errs[strings.ToLower(host)] = err
	r.mu.Unlock()
}

func (r *fakeDirectResolver) callCount(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[host]
}

func (r *fakeDirectResolver) deadlinesFor(host string) []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Time(nil), r.deadlines[host]...)
}

type blockingDirectResolver struct {
	started    chan struct{}
	finished   chan struct{}
	deadlines  chan time.Time
	startOnce  sync.Once
	finishOnce sync.Once
}

func newBlockingDirectResolver() *blockingDirectResolver {
	return &blockingDirectResolver{
		started:   make(chan struct{}),
		finished:  make(chan struct{}),
		deadlines: make(chan time.Time, 1),
	}
}

func (r *blockingDirectResolver) LookupIPAddr(ctx context.Context, _ string) ([]net.IPAddr, error) {
	r.startOnce.Do(func() { close(r.started) })
	deadline, _ := ctx.Deadline()
	if r.deadlines != nil {
		select {
		case r.deadlines <- deadline:
		default:
		}
	}
	<-ctx.Done()
	r.finishOnce.Do(func() {
		if r.finished != nil {
			close(r.finished)
		}
	})
	return nil, ctx.Err()
}

type fakeDirectRead struct {
	payload []byte
	source  net.Addr
	err     error
}

type fakeDirectWrite struct {
	payload []byte
	addr    net.Addr
}

type fakeDirectPacketConn struct {
	mu sync.Mutex

	local *net.UDPAddr
	reads chan fakeDirectRead

	closed     chan struct{}
	closeOnce  sync.Once
	closeCount atomic.Int32

	writes           []fakeDirectWrite
	writeFn          func([]byte, net.Addr) (int, error)
	writeDeadlines   []time.Time
	writeDeadlineErr error
	readDeadlines    []time.Time
	deadlines        []time.Time
}

func newFakeDirectPacketConn(ip net.IP) *fakeDirectPacketConn {
	return &fakeDirectPacketConn{
		local:  &net.UDPAddr{IP: append(net.IP(nil), ip...)},
		reads:  make(chan fakeDirectRead, 32),
		closed: make(chan struct{}),
	}
}

func (c *fakeDirectPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case read := <-c.reads:
		if read.err != nil {
			return 0, nil, read.err
		}
		return copy(p, read.payload), read.source, nil
	}
}

func (c *fakeDirectPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	c.mu.Lock()
	c.writes = append(c.writes, fakeDirectWrite{payload: append([]byte(nil), p...), addr: addr})
	writeFn := c.writeFn
	c.mu.Unlock()
	if writeFn != nil {
		return writeFn(p, addr)
	}
	return len(p), nil
}

func (c *fakeDirectPacketConn) Close() error {
	c.closeCount.Add(1)
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *fakeDirectPacketConn) LocalAddr() net.Addr { return c.local }
func (c *fakeDirectPacketConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadlines = append(c.deadlines, t)
	c.mu.Unlock()
	return nil
}
func (c *fakeDirectPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadlines = append(c.readDeadlines, t)
	c.mu.Unlock()
	return nil
}
func (c *fakeDirectPacketConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadlines = append(c.writeDeadlines, t)
	return c.writeDeadlineErr
}

func (c *fakeDirectPacketConn) injectRead(read fakeDirectRead) {
	select {
	case c.reads <- read:
	case <-c.closed:
	}
}

func (c *fakeDirectPacketConn) setWriteFn(fn func([]byte, net.Addr) (int, error)) {
	c.mu.Lock()
	c.writeFn = fn
	c.mu.Unlock()
}

func (c *fakeDirectPacketConn) writeSnapshot() []fakeDirectWrite {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]fakeDirectWrite(nil), c.writes...)
}

func (c *fakeDirectPacketConn) lastWriteDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.writeDeadlines) == 0 {
		return time.Time{}
	}
	return c.writeDeadlines[len(c.writeDeadlines)-1]
}

func (c *fakeDirectPacketConn) writeDeadlineSnapshot() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Time(nil), c.writeDeadlines...)
}

func (c *fakeDirectPacketConn) setWriteDeadlineErr(err error) {
	c.mu.Lock()
	c.writeDeadlineErr = err
	c.mu.Unlock()
}

type fakeDirectUDPOpener struct {
	mu    sync.Mutex
	calls []string
	addrs []*net.UDPAddr
	conns []*fakeDirectPacketConn
	errs  map[string]error
}

func newFakeDirectUDPOpener() *fakeDirectUDPOpener {
	return &fakeDirectUDPOpener{errs: make(map[string]error)}
}

func (o *fakeDirectUDPOpener) open(_ context.Context, network string, addr *net.UDPAddr) (net.PacketConn, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls = append(o.calls, network)
	o.addrs = append(o.addrs, &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port})
	if err := o.errs[network]; err != nil {
		return nil, err
	}
	conn := newFakeDirectPacketConn(addr.IP)
	o.conns = append(o.conns, conn)
	return conn, nil
}

func openFakeDirectUDP(t *testing.T, d Direct) (*directUDPConn, *fakeDirectUDPOpener) {
	t.Helper()
	opener := newFakeDirectUDPOpener()
	raw, err := d.openUDP(context.Background(), opener.open)
	if err != nil {
		t.Fatalf("OpenUDP: %v", err)
	}
	conn := raw.(*directUDPConn)
	t.Cleanup(func() { _ = conn.Close() })
	return conn, opener
}

func directTestPacket(t *testing.T, target wire.Target, payload []byte) []byte {
	t.Helper()
	packet, err := wire.AppendTarget(nil, target)
	if err != nil {
		t.Fatalf("AppendTarget: %v", err)
	}
	return append(packet, payload...)
}

func directTestDomain(t *testing.T, host string, port uint16) wire.Target {
	t.Helper()
	target, err := wire.NewDomainTarget(host, port)
	if err != nil {
		t.Fatalf("NewDomainTarget: %v", err)
	}
	return target
}

func directTestIP(t *testing.T, ip string, port uint16) wire.Target {
	t.Helper()
	target, err := wire.NewIPTarget(netip.MustParseAddr(ip), port)
	if err != nil {
		t.Fatalf("NewIPTarget: %v", err)
	}
	return target
}

func directTestCacheKey(host string, port uint16) directUDPCacheKey {
	return directUDPCacheKey{host: strings.ToLower(host), port: port}
}

func directTestHasCache(conn *directUDPConn, key directUDPCacheKey) bool {
	conn.cacheMu.Lock()
	defer conn.cacheMu.Unlock()
	return conn.cacheIndexLocked(key) >= 0
}

func directTestCacheLen(conn *directUDPConn) int {
	conn.cacheMu.Lock()
	defer conn.cacheMu.Unlock()
	return len(conn.endpoints)
}

func waitDirectCondition(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

type directPacketWriteResult struct {
	sent bool
	err  error
}

func writeDirectPacketAsync(conn *directUDPConn, packet []byte) <-chan directPacketWriteResult {
	done := make(chan directPacketWriteResult, 1)
	go func() {
		sent, err := conn.WritePacket(packet)
		done <- directPacketWriteResult{sent: sent, err: err}
	}()
	return done
}

func awaitDirectPacketWrite(t *testing.T, what string, done <-chan directPacketWriteResult) directPacketWriteResult {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(time.Second):
		t.Fatalf("%s did not return promptly", what)
		return directPacketWriteResult{}
	}
}

func waitDirectResolverFinished(t *testing.T, resolver *blockingDirectResolver) {
	t.Helper()
	select {
	case <-resolver.finished:
	case <-time.After(time.Second):
		t.Fatal("resolver did not observe cancellation")
	}
}

func TestDirectOpenUDPPolicy(t *testing.T) {
	t.Run("zero value binds both wildcard families", func(t *testing.T) {
		conn, opener := openFakeDirectUDP(t, Direct{})
		if len(conn.families) != 2 {
			t.Fatalf("families = %d, want 2", len(conn.families))
		}
		if got := strings.Join(opener.calls, ","); got != "udp4,udp6" {
			t.Fatalf("networks = %s, want udp4,udp6", got)
		}
		if got := opener.addrs[0].IP.String(); got != "0.0.0.0" {
			t.Fatalf("IPv4 bind = %s, want 0.0.0.0", got)
		}
		if got := opener.addrs[1].IP.String(); got != "::" {
			t.Fatalf("IPv6 bind = %s, want ::", got)
		}
	})

	t.Run("source addresses and disabled family", func(t *testing.T) {
		d := Direct{
			SourceAddr4: net.ParseIP("192.0.2.10"),
			SourceAddr6: net.ParseIP("2001:db8::10"),
			DisableIPv6: true,
		}
		_, opener := openFakeDirectUDP(t, d)
		if got := strings.Join(opener.calls, ","); got != "udp4" {
			t.Fatalf("networks = %s, want udp4", got)
		}
		if got := opener.addrs[0].IP.String(); got != "192.0.2.10" {
			t.Fatalf("IPv4 source = %s, want 192.0.2.10", got)
		}

		d.DisableIPv4, d.DisableIPv6 = true, false
		_, opener = openFakeDirectUDP(t, d)
		if got := strings.Join(opener.calls, ","); got != "udp6" {
			t.Fatalf("networks = %s, want udp6", got)
		}
		if got := opener.addrs[0].IP.String(); got != "2001:db8::10" {
			t.Fatalf("IPv6 source = %s, want 2001:db8::10", got)
		}
	})

	t.Run("invalid policy", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			d    Direct
		}{
			{name: "both disabled", d: Direct{DisableIPv4: true, DisableIPv6: true}},
			{name: "IPv6 in source4", d: Direct{SourceAddr4: net.ParseIP("::1")}},
			{name: "IPv4 in source6", d: Direct{SourceAddr6: net.ParseIP("127.0.0.1")}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				opener := newFakeDirectUDPOpener()
				if _, err := tc.d.openUDP(context.Background(), opener.open); err == nil {
					t.Fatal("OpenUDP succeeded, want policy error")
				}
				if len(opener.calls) != 0 {
					t.Fatalf("bind calls = %v, want none", opener.calls)
				}
			})
		}
	})

	t.Run("one bind failure is tolerated", func(t *testing.T) {
		opener := newFakeDirectUDPOpener()
		opener.errs["udp6"] = errors.New("IPv6 unavailable")
		raw, err := (Direct{}).openUDP(context.Background(), opener.open)
		if err != nil {
			t.Fatalf("OpenUDP: %v", err)
		}
		conn := raw.(*directUDPConn)
		defer conn.Close()
		if len(conn.families) != 1 || conn.families[0].family != directFamily4 {
			t.Fatalf("families = %+v, want only IPv4", conn.families)
		}
	})

	t.Run("all bind failures are fatal", func(t *testing.T) {
		opener := newFakeDirectUDPOpener()
		opener.errs["udp4"] = errors.New("IPv4 unavailable")
		opener.errs["udp6"] = errors.New("IPv6 unavailable")
		if _, err := (Direct{}).openUDP(context.Background(), opener.open); !errors.Is(err, errDirectNoUDPFamily) {
			t.Fatalf("OpenUDP error = %v, want errDirectNoUDPFamily", err)
		}
	})
}

func TestDirectUDPTimeoutFallback(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout time.Duration
	}{
		{name: "zero"},
		{name: "negative", timeout: -time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := newDirectUDPConn(Direct{UDPDialTimeout: tc.timeout})
			defer conn.cancel()
			if conn.timeout != dialTimeout {
				t.Fatalf("UDP timeout = %s, want default %s", conn.timeout, dialTimeout)
			}
		})
	}
}

func TestDirectOpenUDPCancellationClosesBoundSocket(t *testing.T) {
	for _, tc := range []struct {
		name string
		d    Direct
	}{
		{name: "dual stack", d: Direct{}},
		{name: "single family", d: Direct{DisableIPv6: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			var bound *fakeDirectPacketConn
			listen := func(_ context.Context, _ string, addr *net.UDPAddr) (net.PacketConn, error) {
				bound = newFakeDirectPacketConn(addr.IP)
				cancel()
				return bound, nil
			}
			if _, err := tc.d.openUDP(ctx, listen); !errors.Is(err, context.Canceled) {
				t.Fatalf("OpenUDP error = %v, want context.Canceled", err)
			}
			if bound == nil || bound.closeCount.Load() != 1 {
				t.Fatalf("bound socket = %#v, want one closed socket", bound)
			}
		})
	}
}

func TestDirectUDPReadEncodingAndDrops(t *testing.T) {
	t.Run("IPv4 source and short buffer", func(t *testing.T) {
		conn, opener := openFakeDirectUDP(t, Direct{DisableIPv6: true})
		packetConn := opener.conns[0]
		packetConn.injectRead(fakeDirectRead{
			payload: []byte("hello"),
			source:  &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 5353},
		})
		want := directTestPacket(t, directTestIP(t, "192.0.2.1", 5353), []byte("hello"))
		buf := make([]byte, len(want))
		n, err := conn.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("Read = %x, %v; want %x", buf[:n], err, want)
		}

		packetConn.injectRead(fakeDirectRead{
			payload: []byte("short"),
			source:  &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 5353},
		})
		n, err = conn.Read(make([]byte, len(want)-1))
		if n != 0 || !errors.Is(err, io.ErrShortBuffer) {
			t.Fatalf("short Read = %d, %v; want 0, io.ErrShortBuffer", n, err)
		}
	})

	t.Run("IPv6 source", func(t *testing.T) {
		conn, opener := openFakeDirectUDP(t, Direct{DisableIPv4: true})
		opener.conns[0].injectRead(fakeDirectRead{
			payload: []byte("v6"),
			source:  &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 53},
		})
		want := directTestPacket(t, directTestIP(t, "2001:db8::1", 53), []byte("v6"))
		buf := make([]byte, len(want))
		n, err := conn.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("Read = %x, %v; want %x", buf[:n], err, want)
		}
	})

	t.Run("invalid and oversized packets are dropped", func(t *testing.T) {
		conn, opener := openFakeDirectUDP(t, Direct{DisableIPv6: true})
		packetConn := opener.conns[0]
		packetConn.injectRead(fakeDirectRead{payload: []byte("bad"), source: &net.UDPAddr{Port: 0}})
		packetConn.injectRead(fakeDirectRead{
			payload: bytes.Repeat([]byte{0xa5}, wire.MaxUDPPacket),
			source:  &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 53},
		})
		packetConn.injectRead(fakeDirectRead{
			payload: []byte("next"),
			source:  &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 53},
		})
		want := directTestPacket(t, directTestIP(t, "192.0.2.1", 53), []byte("next"))
		buf := make([]byte, wire.MaxUDPPacket+32)
		n, err := conn.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("Read = %x, %v; want %x", buf[:n], err, want)
		}
	})
}

func TestDirectUDPWriteAddressAndDropSemantics(t *testing.T) {
	resolver := newFakeDirectResolver()
	resolver.setAddrs("example.test", net.IPAddr{IP: net.ParseIP("192.0.2.10")})
	d := Direct{DisableIPv6: true, Resolver: resolver}
	conn, opener := openFakeDirectUDP(t, d)
	packetConn := opener.conns[0]
	target := directTestDomain(t, "example.test", 53)
	packet := directTestPacket(t, target, []byte("query"))
	if sent, err := conn.WritePacket(packet); !sent || err != nil {
		t.Fatalf("WritePacket = %t, %v; want true, nil", sent, err)
	}
	writes := packetConn.writeSnapshot()
	if len(writes) != 1 || string(writes[0].payload) != "query" {
		t.Fatalf("writes = %+v, want one query payload", writes)
	}
	addr, ok := writes[0].addr.(*net.UDPAddr)
	if !ok || addr.IP.String() != "192.0.2.10" || addr.Port != 53 {
		t.Fatalf("write address = %#v, want 192.0.2.10:53", writes[0].addr)
	}

	otherPort := directTestPacket(t, directTestDomain(t, "example.test", 54), []byte("other"))
	if sent, err := conn.WritePacket(otherPort); !sent || err != nil {
		t.Fatalf("second-port WritePacket = %t, %v; want true, nil", sent, err)
	}
	if got := resolver.callCount("example.test"); got != 2 {
		t.Fatalf("same-host different-port resolutions = %d, want 2", got)
	}
	if !directTestHasCache(conn, directTestCacheKey("example.test", 53)) || !directTestHasCache(conn, directTestCacheKey("example.test", 54)) {
		t.Fatal("host+port cache keys collided")
	}

	before := len(packetConn.writeSnapshot())
	invalid := []byte{0xff}
	if sent, err := conn.WritePacket(invalid); sent || err != nil {
		t.Fatalf("invalid WritePacket = %t, %v; want false, nil", sent, err)
	}
	oversize := make([]byte, wire.MaxUDPPacket+1)
	if sent, err := conn.WritePacket(oversize); sent || err != nil {
		t.Fatalf("oversize WritePacket = %t, %v; want false, nil", sent, err)
	}
	unavailable := directTestPacket(t, directTestIP(t, "2001:db8::1", 53), []byte("v6"))
	if sent, err := conn.WritePacket(unavailable); sent || err != nil {
		t.Fatalf("unavailable-family WritePacket = %t, %v; want false, nil", sent, err)
	}
	if got := len(packetConn.writeSnapshot()); got != before {
		t.Fatalf("drop writes = %d, want %d", got, before)
	}

	resolver.setErr("bad.test", errors.New("resolve failed"))
	bad := directTestPacket(t, directTestDomain(t, "bad.test", 53), []byte("x"))
	if sent, err := conn.WritePacket(bad); sent || err != nil {
		t.Fatalf("resolve-failure WritePacket = %t, %v; want false, nil", sent, err)
	}

	resolver.setAddrs("new.test", net.IPAddr{IP: net.ParseIP("192.0.2.11")})
	packetConn.setWriteFn(func([]byte, net.Addr) (int, error) { return 0, os.ErrDeadlineExceeded })
	newPacket := directTestPacket(t, directTestDomain(t, "new.test", 53), []byte("timeout"))
	if sent, err := conn.WritePacket(newPacket); sent || err != nil {
		t.Fatalf("send-timeout WritePacket = %t, %v; want false, nil", sent, err)
	}
	if directTestHasCache(conn, directTestCacheKey("new.test", 53)) {
		t.Fatal("timed-out new endpoint entered cache")
	}
	if !directTestHasCache(conn, directTestCacheKey("example.test", 53)) {
		t.Fatal("existing cache entry was not retained")
	}

	resolver.setAddrs("too-large.test", net.IPAddr{IP: net.ParseIP("192.0.2.15")})
	packetConn.setWriteFn(func([]byte, net.Addr) (int, error) { return 0, syscall.EMSGSIZE })
	tooLarge := directTestPacket(t, directTestDomain(t, "too-large.test", 53), []byte("too large"))
	if sent, err := conn.WritePacket(tooLarge); sent || err != nil {
		t.Fatalf("EMSGSIZE WritePacket = %t, %v; want false, nil", sent, err)
	}
	if directTestHasCache(conn, directTestCacheKey("too-large.test", 53)) {
		t.Fatal("EMSGSIZE endpoint entered cache")
	}

	resolver.setAddrs("partial.test", net.IPAddr{IP: net.ParseIP("192.0.2.12")})
	packetConn.setWriteFn(func(p []byte, _ net.Addr) (int, error) { return len(p) - 1, nil })
	partial := directTestPacket(t, directTestDomain(t, "partial.test", 53), []byte("partial"))
	if sent, err := conn.WritePacket(partial); sent || err != nil {
		t.Fatalf("partial WritePacket = %t, %v; want false, nil", sent, err)
	}
	if directTestHasCache(conn, directTestCacheKey("partial.test", 53)) {
		t.Fatal("partial WriteTo inserted cache entry")
	}

	sendErr := errors.New("transport send failed")
	resolver.setAddrs("send-error.test", net.IPAddr{IP: net.ParseIP("192.0.2.13")})
	packetConn.setWriteFn(func([]byte, net.Addr) (int, error) { return 0, sendErr })
	sendErrPacket := directTestPacket(t, directTestDomain(t, "send-error.test", 53), []byte("send error"))
	if sent, err := conn.WritePacket(sendErrPacket); sent || err != nil {
		t.Fatalf("send-error WritePacket = %t, %v; want false, nil", sent, err)
	}

	resolver.setAddrs("closed.test", net.IPAddr{IP: net.ParseIP("192.0.2.14")})
	packetConn.setWriteFn(func([]byte, net.Addr) (int, error) { return 0, net.ErrClosed })
	closedPacket := directTestPacket(t, directTestDomain(t, "closed.test", 53), []byte("closed"))
	if sent, err := conn.WritePacket(closedPacket); sent || err != nil {
		t.Fatalf("closed transport WritePacket = %t, %v; want false, nil", sent, err)
	}

	packetConn.setWriteFn(nil)
	if n, err := conn.Write(packet); n != len(packet) || err != nil {
		t.Fatalf("compatible Write = %d, %v; want %d, nil", n, err, len(packet))
	}
	if n, err := conn.Write(invalid); n != len(invalid) || err != nil {
		t.Fatalf("compatible dropped Write = %d, %v; want %d, nil", n, err, len(invalid))
	}
}

func TestDirectUDPWritePacketContinuesAfterCandidateDrop(t *testing.T) {
	for _, name := range []string{"deadline error", "send error", "short write", "family close"} {
		t.Run(name, func(t *testing.T) {
			resolver := newFakeDirectResolver()
			resolver.setAddrs("fallback.test",
				net.IPAddr{IP: net.ParseIP("192.0.2.10")},
				net.IPAddr{IP: net.ParseIP("2001:db8::10")},
			)
			conn, opener := openFakeDirectUDP(t, Direct{Resolver: resolver})
			v4, v6 := opener.conns[0], opener.conns[1]
			wantV4Writes := 1
			if name == "deadline error" {
				v4.setWriteDeadlineErr(errors.New("candidate deadline failed"))
				wantV4Writes = 0
			} else {
				v4.setWriteFn(func(p []byte, _ net.Addr) (int, error) {
					switch name {
					case "send error":
						return 0, errors.New("candidate send failed")
					case "short write":
						return len(p) - 1, nil
					default:
						_ = v4.Close()
						return 0, net.ErrClosed
					}
				})
			}

			packet := directTestPacket(t, directTestDomain(t, "fallback.test", 53), []byte("fallback"))
			if sent, err := conn.WritePacket(packet); !sent || err != nil {
				t.Fatalf("WritePacket = %t, %v; want true, nil", sent, err)
			}
			if got := len(v4.writeSnapshot()); got != wantV4Writes {
				t.Fatalf("IPv4 write attempts = %d, want %d", got, wantV4Writes)
			}
			writes := v6.writeSnapshot()
			if len(writes) != 1 || string(writes[0].payload) != "fallback" {
				t.Fatalf("IPv6 writes = %+v, want one fallback payload", writes)
			}
			addr, ok := writes[0].addr.(*net.UDPAddr)
			if !ok || addr.IP.String() != "2001:db8::10" || addr.Port != 53 {
				t.Fatalf("fallback address = %#v, want 2001:db8::10:53", writes[0].addr)
			}
			if !directTestHasCache(conn, directTestCacheKey("fallback.test", 53)) {
				t.Fatal("successful fallback endpoint was not cached")
			}
			if err := conn.terminalError(); err != nil {
				t.Fatalf("fallback caused terminal error: %v", err)
			}
		})
	}
}

func TestDirectUDPConcurrentFamilyCloseDropsOnlyThatPacket(t *testing.T) {
	conn, opener := openFakeDirectUDP(t, Direct{})
	v4, v6 := opener.conns[0], opener.conns[1]
	v4.setWriteFn(func([]byte, net.Addr) (int, error) {
		_ = v4.Close()
		return 0, net.ErrClosed
	})

	closedFamily := directTestPacket(t, directTestIP(t, "192.0.2.10", 53), []byte("drop"))
	if sent, err := conn.WritePacket(closedFamily); sent || err != nil {
		t.Fatalf("closed-family WritePacket = %t, %v; want false, nil", sent, err)
	}
	healthyFamily := directTestPacket(t, directTestIP(t, "2001:db8::10", 53), []byte("send"))
	if sent, err := conn.WritePacket(healthyFamily); !sent || err != nil {
		t.Fatalf("healthy-family WritePacket = %t, %v; want true, nil", sent, err)
	}
	if got := len(v6.writeSnapshot()); got != 1 {
		t.Fatalf("healthy-family writes = %d, want 1", got)
	}
	if err := conn.terminalError(); err != nil {
		t.Fatalf("one-family close caused terminal error: %v", err)
	}
}

func TestDirectUDPWritePacketCloseDuringSendReturnsClosed(t *testing.T) {
	conn, opener := openFakeDirectUDP(t, Direct{DisableIPv6: true})
	opener.conns[0].setWriteFn(func([]byte, net.Addr) (int, error) {
		_ = conn.Close()
		return 0, net.ErrClosed
	})
	packet := directTestPacket(t, directTestIP(t, "192.0.2.10", 53), []byte("x"))
	if sent, err := conn.WritePacket(packet); sent || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WritePacket during Close = %t, %v; want false, net.ErrClosed", sent, err)
	}
}

func TestDirectUDPWritePacketTerminalFailureDuringSendReturnsError(t *testing.T) {
	conn, opener := openFakeDirectUDP(t, Direct{})
	opener.conns[0].setWriteFn(func([]byte, net.Addr) (int, error) {
		conn.failFamily(conn.families[0], errors.New("IPv4 failed"))
		conn.failFamily(conn.families[1], errors.New("IPv6 failed"))
		return 0, errors.New("send failed")
	})
	packet := directTestPacket(t, directTestIP(t, "192.0.2.10", 53), []byte("x"))
	if sent, err := conn.WritePacket(packet); sent || !errors.Is(err, errDirectAllUDPFamiliesFailed) {
		t.Fatalf("WritePacket during terminal failure = %t, %v; want false, errDirectAllUDPFamiliesFailed", sent, err)
	}
}

func TestDirectUDPWriteTimeoutDropsAndRetainsCache(t *testing.T) {
	resolver := newFakeDirectResolver()
	resolver.setAddrs("cached.test", net.IPAddr{IP: net.ParseIP("192.0.2.10")})
	d := Direct{DisableIPv6: true, Resolver: resolver}
	conn, _ := openFakeDirectUDP(t, d)
	cached := directTestPacket(t, directTestDomain(t, "cached.test", 53), []byte("cached"))
	if sent, err := conn.WritePacket(cached); !sent || err != nil {
		t.Fatalf("initial WritePacket = %t, %v; want true, nil", sent, err)
	}

	blocking := newBlockingDirectResolver()
	conn.resolver = blocking
	conn.timeout = 100 * time.Millisecond
	packet := directTestPacket(t, directTestDomain(t, "slow.test", 53), []byte("slow"))
	started := time.Now()
	if sent, err := conn.WritePacket(packet); sent || err != nil {
		t.Fatalf("timeout WritePacket = %t, %v; want false, nil", sent, err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("timeout Write took %s", elapsed)
	}
	select {
	case <-blocking.started:
	default:
		t.Fatal("resolver was not called")
	}
	select {
	case <-blocking.finished:
	case <-time.After(time.Second):
		t.Fatal("resolver did not observe timeout cancellation")
	}
	if !directTestHasCache(conn, directTestCacheKey("cached.test", 53)) {
		t.Fatal("timeout evicted existing cache entry")
	}
}

func TestDirectUDPWritePacketDeadlineErrorDrops(t *testing.T) {
	conn, opener := openFakeDirectUDP(t, Direct{DisableIPv6: true})
	opener.conns[0].setWriteDeadlineErr(errors.New("socket deadline failed"))
	packet := directTestPacket(t, directTestIP(t, "192.0.2.1", 53), []byte("x"))
	if sent, err := conn.WritePacket(packet); sent || err != nil {
		t.Fatalf("deadline-error WritePacket = %t, %v; want false, nil", sent, err)
	}
	if n, err := conn.Write(packet); n != len(packet) || err != nil {
		t.Fatalf("deadline-error Write = %d, %v; want %d, nil", n, err, len(packet))
	}
}

func TestDirectUDPWriteDeadlineBoundsLookupAndSend(t *testing.T) {
	t.Run("dial timeout caps a later write deadline", func(t *testing.T) {
		resolver := newFakeDirectResolver()
		resolver.setAddrs("deadline.test", net.IPAddr{IP: net.ParseIP("192.0.2.10")})
		d := Direct{DisableIPv6: true, Resolver: resolver, UDPDialTimeout: 2 * time.Second}
		conn, opener := openFakeDirectUDP(t, d)
		writeDeadline := time.Now().Add(time.Hour)
		if err := conn.SetWriteDeadline(writeDeadline); err != nil {
			t.Fatalf("SetWriteDeadline: %v", err)
		}
		before := len(opener.conns[0].writeDeadlineSnapshot())
		packet := directTestPacket(t, directTestDomain(t, "deadline.test", 53), []byte("x"))
		if sent, err := conn.WritePacket(packet); !sent || err != nil {
			t.Fatalf("WritePacket = %t, %v; want true, nil", sent, err)
		}
		lookups := resolver.deadlinesFor("deadline.test")
		if len(lookups) != 1 {
			t.Fatalf("lookup deadlines = %v, want one", lookups)
		}
		if remaining := time.Until(lookups[0]); remaining < time.Second || remaining > 3*time.Second {
			t.Fatalf("lookup deadline remaining = %s, want about 2s", remaining)
		}
		socketDeadlines := opener.conns[0].writeDeadlineSnapshot()[before:]
		if len(socketDeadlines) != 2 {
			t.Fatalf("socket deadline changes = %v, want apply and restore", socketDeadlines)
		}
		if !socketDeadlines[0].Equal(lookups[0]) {
			t.Fatalf("socket write deadline = %s, lookup deadline = %s", socketDeadlines[0], lookups[0])
		}
		if !socketDeadlines[1].Equal(writeDeadline) {
			t.Fatalf("restored socket deadline = %s, want %s", socketDeadlines[1], writeDeadline)
		}
	})

	t.Run("an earlier write deadline caps the dial timeout", func(t *testing.T) {
		resolver := newFakeDirectResolver()
		resolver.setAddrs("deadline.test", net.IPAddr{IP: net.ParseIP("192.0.2.10")})
		d := Direct{DisableIPv6: true, Resolver: resolver, UDPDialTimeout: time.Hour}
		conn, opener := openFakeDirectUDP(t, d)
		writeDeadline := time.Now().Add(2 * time.Second)
		if err := conn.SetWriteDeadline(writeDeadline); err != nil {
			t.Fatalf("SetWriteDeadline: %v", err)
		}
		before := len(opener.conns[0].writeDeadlineSnapshot())
		packet := directTestPacket(t, directTestDomain(t, "deadline.test", 53), []byte("x"))
		if sent, err := conn.WritePacket(packet); !sent || err != nil {
			t.Fatalf("WritePacket = %t, %v; want true, nil", sent, err)
		}
		lookups := resolver.deadlinesFor("deadline.test")
		if len(lookups) != 1 || !lookups[0].Equal(writeDeadline) {
			t.Fatalf("lookup deadlines = %v, want [%s]", lookups, writeDeadline)
		}
		socketDeadlines := opener.conns[0].writeDeadlineSnapshot()[before:]
		if len(socketDeadlines) != 2 || !socketDeadlines[0].Equal(writeDeadline) {
			t.Fatalf("socket deadline changes = %v, want first %s", socketDeadlines, writeDeadline)
		}
	})
}

func TestDirectUDPWriteDeadlineCancelsBlockedLookup(t *testing.T) {
	packet := directTestPacket(t, directTestDomain(t, "blocked.test", 53), []byte("x"))

	t.Run("past deadline", func(t *testing.T) {
		conn, _ := openFakeDirectUDP(t, Direct{DisableIPv6: true})
		conn.resolver = newBlockingDirectResolver()
		conn.timeout = time.Hour
		if err := conn.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatalf("SetWriteDeadline: %v", err)
		}
		result := awaitDirectPacketWrite(t, "past-deadline WritePacket", writeDirectPacketAsync(conn, packet))
		if result.sent || result.err != nil {
			t.Fatalf("past-deadline WritePacket = %t, %v; want false, nil", result.sent, result.err)
		}
	})

	t.Run("short deadline bounds the resolver", func(t *testing.T) {
		conn, _ := openFakeDirectUDP(t, Direct{DisableIPv6: true})
		blocking := newBlockingDirectResolver()
		conn.resolver = blocking
		conn.timeout = time.Hour
		writeDeadline := time.Now().Add(250 * time.Millisecond)
		if err := conn.SetWriteDeadline(writeDeadline); err != nil {
			t.Fatalf("SetWriteDeadline: %v", err)
		}
		done := writeDirectPacketAsync(conn, packet)
		select {
		case <-blocking.started:
		case <-time.After(time.Second):
			t.Fatal("WritePacket did not reach resolver")
		}
		select {
		case deadline := <-blocking.deadlines:
			if !deadline.Equal(writeDeadline) {
				t.Fatalf("resolver deadline = %s, want %s", deadline, writeDeadline)
			}
		case <-time.After(time.Second):
			t.Fatal("resolver did not report its deadline")
		}
		result := awaitDirectPacketWrite(t, "short-deadline WritePacket", done)
		if result.sent || result.err != nil {
			t.Fatalf("short-deadline WritePacket = %t, %v; want false, nil", result.sent, result.err)
		}
		waitDirectResolverFinished(t, blocking)
	})

	t.Run("shortening a deadline wakes the resolver", func(t *testing.T) {
		conn, _ := openFakeDirectUDP(t, Direct{DisableIPv6: true})
		blocking := newBlockingDirectResolver()
		conn.resolver = blocking
		conn.timeout = time.Hour
		done := writeDirectPacketAsync(conn, packet)
		select {
		case <-blocking.started:
		case <-time.After(time.Second):
			t.Fatal("WritePacket did not reach resolver")
		}
		if err := conn.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatalf("SetWriteDeadline: %v", err)
		}
		result := awaitDirectPacketWrite(t, "deadline-change WritePacket", done)
		if result.sent || result.err != nil {
			t.Fatalf("deadline-change WritePacket = %t, %v; want false, nil", result.sent, result.err)
		}
		waitDirectResolverFinished(t, blocking)
	})

	t.Run("extending a deadline abandons the stale lookup", func(t *testing.T) {
		conn, _ := openFakeDirectUDP(t, Direct{DisableIPv6: true})
		blocking := newBlockingDirectResolver()
		conn.resolver = blocking
		conn.timeout = time.Hour
		if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("initial SetWriteDeadline: %v", err)
		}
		done := writeDirectPacketAsync(conn, packet)
		select {
		case <-blocking.started:
		case <-time.After(time.Second):
			t.Fatal("WritePacket did not reach resolver")
		}
		if err := conn.SetWriteDeadline(time.Now().Add(time.Hour)); err != nil {
			t.Fatalf("extended SetWriteDeadline: %v", err)
		}
		result := awaitDirectPacketWrite(t, "extended-deadline WritePacket", done)
		if result.sent || result.err != nil {
			t.Fatalf("extended-deadline WritePacket = %t, %v; want false, nil", result.sent, result.err)
		}
		waitDirectResolverFinished(t, blocking)

		if err := conn.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatalf("clear SetWriteDeadline: %v", err)
		}
		fresh := newFakeDirectResolver()
		fresh.setAddrs("blocked.test", net.IPAddr{IP: net.ParseIP("192.0.2.10")})
		conn.resolver = fresh
		if sent, err := conn.WritePacket(packet); !sent || err != nil {
			t.Fatalf("WritePacket after deadline change = %t, %v; want true, nil", sent, err)
		}
	})
}

func TestDirectUDPDualFamilyConcurrentReceive(t *testing.T) {
	conn, opener := openFakeDirectUDP(t, Direct{})
	const perFamily = 16
	for i := 0; i < perFamily; i++ {
		opener.conns[0].injectRead(fakeDirectRead{
			payload: []byte(fmt.Sprintf("v4-%02d", i)),
			source:  &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 5353},
		})
		opener.conns[1].injectRead(fakeDirectRead{
			payload: []byte(fmt.Sprintf("v6-%02d", i)),
			source:  &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 5353},
		})
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}

	type readBatch struct {
		packets [][]byte
		err     error
	}
	const readers = 4
	batches := make(chan readBatch, readers)
	for i := 0; i < readers; i++ {
		go func() {
			batch := readBatch{}
			buf := make([]byte, wire.MaxUDPPacket+32)
			for j := 0; j < 2*perFamily/readers; j++ {
				n, err := conn.Read(buf)
				if err != nil {
					batch.err = err
					batches <- batch
					return
				}
				batch.packets = append(batch.packets, append([]byte(nil), buf[:n]...))
			}
			batches <- batch
		}()
	}

	counts := map[string]int{"v4": 0, "v6": 0}
	seen := make(map[string]bool)
	for i := 0; i < readers; i++ {
		select {
		case batch := <-batches:
			if batch.err != nil {
				t.Fatalf("concurrent Read: %v", batch.err)
			}
			for _, packet := range batch.packets {
				target, offset, err := wire.DecodeTarget(packet)
				if err != nil {
					t.Fatalf("DecodeTarget: %v", err)
				}
				family := "v4"
				if target.Addr.Is6() {
					family = "v6"
				}
				payload := string(packet[offset:])
				if seen[payload] {
					t.Fatalf("duplicate payload %q", payload)
				}
				seen[payload] = true
				counts[family]++
			}
		case <-time.After(6 * time.Second):
			t.Fatal("concurrent Reads did not complete")
		}
	}
	if counts["v4"] != perFamily || counts["v6"] != perFamily {
		t.Fatalf("received families = %v, want %d from each", counts, perFamily)
	}
}

func TestDirectUDPLRUFullAndMoveToFront(t *testing.T) {
	resolver := newFakeDirectResolver()
	for i := 0; i < directUDPEndpointCapacity+1; i++ {
		resolver.setAddrs(fmt.Sprintf("h%d.test", i), net.IPAddr{IP: net.ParseIP(fmt.Sprintf("192.0.2.%d", i+1))})
	}
	d := Direct{DisableIPv6: true, Resolver: resolver}
	conn, opener := openFakeDirectUDP(t, d)
	packetConn := opener.conns[0]
	for i := 0; i < directUDPEndpointCapacity; i++ {
		target := directTestDomain(t, fmt.Sprintf("h%d.test", i), 53)
		if _, err := conn.Write(directTestPacket(t, target, []byte("x"))); err != nil {
			t.Fatalf("fill Write %d: %v", i, err)
		}
	}
	if got := directTestCacheLen(conn); got != directUDPEndpointCapacity {
		t.Fatalf("cache length = %d, want %d", got, directUDPEndpointCapacity)
	}

	packetConn.setWriteFn(func([]byte, net.Addr) (int, error) { return 0, syscall.ECONNREFUSED })
	hit := directTestPacket(t, directTestDomain(t, "H0.TEST", 53), []byte("hit"))
	if _, err := conn.Write(hit); err != nil {
		t.Fatalf("cache-hit Write: %v", err)
	}
	if got := resolver.callCount("H0.TEST"); got != 0 {
		t.Fatalf("case-insensitive cache hit resolved %d times", got)
	}
	newPacket := directTestPacket(t, directTestDomain(t, "h64.test", 53), []byte("new"))
	if _, err := conn.Write(newPacket); err != nil {
		t.Fatalf("failed new Write: %v", err)
	}
	if got := directTestCacheLen(conn); got != directUDPEndpointCapacity {
		t.Fatalf("failed send changed cache length to %d", got)
	}
	if !directTestHasCache(conn, directTestCacheKey("h1.test", 53)) {
		t.Fatal("failed send evicted an entry")
	}

	packetConn.setWriteFn(nil)
	if _, err := conn.Write(newPacket); err != nil {
		t.Fatalf("successful new Write: %v", err)
	}
	if directTestHasCache(conn, directTestCacheKey("h1.test", 53)) {
		t.Fatal("successful insertion did not evict LRU h1.test")
	}
	if !directTestHasCache(conn, directTestCacheKey("h0.test", 53)) {
		t.Fatal("failed cache hit did not move h0.test to front")
	}
	if got := resolver.callCount("h0.test"); got != 1 {
		t.Fatalf("h0.test resolutions = %d, want 1", got)
	}
	if got := resolver.callCount("h64.test"); got != 2 {
		t.Fatalf("h64.test resolutions = %d, want 2", got)
	}
}

func TestDirectUDPCachedFailedFamilyReresolves(t *testing.T) {
	resolver := newFakeDirectResolver()
	v4 := net.IPAddr{IP: net.ParseIP("192.0.2.10")}
	v6 := net.IPAddr{IP: net.ParseIP("2001:db8::10")}
	resolver.setAddrs("dual.test", v4)
	d := Direct{Resolver: resolver}
	conn, opener := openFakeDirectUDP(t, d)
	packet := directTestPacket(t, directTestDomain(t, "dual.test", 53), []byte("first"))
	if _, err := conn.Write(packet); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	if !directTestHasCache(conn, directTestCacheKey("dual.test", 53)) {
		t.Fatal("first endpoint was not cached")
	}

	resolver.setAddrs("dual.test", v4, v6)
	opener.conns[0].injectRead(fakeDirectRead{err: errors.New("permanent IPv4 failure")})
	waitDirectCondition(t, "IPv4 family failure", func() bool { return conn.families[0].failed.Load() })
	if _, err := conn.Write(directTestPacket(t, directTestDomain(t, "DUAL.TEST", 53), []byte("second"))); err != nil {
		t.Fatalf("re-resolve Write: %v", err)
	}
	if got := resolver.callCount("DUAL.TEST"); got != 1 {
		t.Fatalf("re-resolution calls = %d, want 1", got)
	}
	writes := opener.conns[1].writeSnapshot()
	if len(writes) != 1 {
		t.Fatalf("IPv6 writes = %d, want 1", len(writes))
	}
	if got := writes[0].addr.(*net.UDPAddr).IP.String(); got != "2001:db8::10" {
		t.Fatalf("re-resolved address = %s, want 2001:db8::10", got)
	}
}

func TestDirectUDPFamilyFailureAndTransientErrors(t *testing.T) {
	conn, opener := openFakeDirectUDP(t, Direct{})
	v4, v6 := opener.conns[0], opener.conns[1]
	v4.injectRead(fakeDirectRead{err: &net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNREFUSED}})
	v4.injectRead(fakeDirectRead{payload: []byte("v4"), source: &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 53}})
	want4 := directTestPacket(t, directTestIP(t, "192.0.2.1", 53), []byte("v4"))
	buf := make([]byte, 128)
	if n, err := conn.Read(buf); err != nil || !bytes.Equal(buf[:n], want4) {
		t.Fatalf("Read after transient error = %x, %v; want %x", buf[:n], err, want4)
	}

	v4.injectRead(fakeDirectRead{err: errors.New("permanent IPv4 failure")})
	waitDirectCondition(t, "IPv4 family failure", func() bool { return conn.families[0].failed.Load() })
	v6.injectRead(fakeDirectRead{payload: []byte("v6"), source: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 53}})
	want6 := directTestPacket(t, directTestIP(t, "2001:db8::1", 53), []byte("v6"))
	if n, err := conn.Read(buf); err != nil || !bytes.Equal(buf[:n], want6) {
		t.Fatalf("Read from surviving family = %x, %v; want %x", buf[:n], err, want6)
	}

	v6.injectRead(fakeDirectRead{err: errors.New("permanent IPv6 failure")})
	waitDirectCondition(t, "IPv6 family failure", func() bool { return conn.families[1].failed.Load() })
	if _, err := conn.Read(buf); !errors.Is(err, errDirectAllUDPFamiliesFailed) {
		t.Fatalf("terminal Read error = %v, want errDirectAllUDPFamiliesFailed", err)
	}
	if _, err := conn.Write([]byte{0xff}); !errors.Is(err, errDirectAllUDPFamiliesFailed) {
		t.Fatalf("terminal Write error = %v, want errDirectAllUDPFamiliesFailed", err)
	}
	if sent, err := conn.WritePacket([]byte{0xff}); sent || !errors.Is(err, errDirectAllUDPFamiliesFailed) {
		t.Fatalf("terminal WritePacket = %t, %v; want false, errDirectAllUDPFamiliesFailed", sent, err)
	}
}

func TestDirectUDPCloseAndDeadlines(t *testing.T) {
	t.Run("deadlines and idempotent close", func(t *testing.T) {
		resolver := newFakeDirectResolver()
		resolver.setAddrs("cached.test", net.IPAddr{IP: net.ParseIP("192.0.2.10")})
		conn, opener := openFakeDirectUDP(t, Direct{Resolver: resolver})
		cached := directTestPacket(t, directTestDomain(t, "cached.test", 53), []byte("cached"))
		if sent, err := conn.WritePacket(cached); !sent || err != nil {
			t.Fatalf("cache-populating WritePacket = %t, %v; want true, nil", sent, err)
		}
		if got := directTestCacheLen(conn); got != 1 {
			t.Fatalf("cache length before Close = %d, want 1", got)
		}
		deadline := time.Now().Add(-time.Second)
		if err := conn.SetReadDeadline(deadline); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		if _, err := conn.Read(make([]byte, 16)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expired Read error = %v, want os.ErrDeadlineExceeded", err)
		}
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			t.Fatalf("clear read deadline: %v", err)
		}

		readDone := make(chan error, 1)
		go func() {
			_, err := conn.Read(make([]byte, 16))
			readDone <- err
		}()
		if err := conn.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatalf("update read deadline: %v", err)
		}
		select {
		case err := <-readDone:
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("updated deadline error = %v, want os.ErrDeadlineExceeded", err)
			}
		case <-time.After(time.Second):
			t.Fatal("Read did not observe updated deadline")
		}

		writeDeadline := time.Now().Add(time.Minute)
		if err := conn.SetWriteDeadline(writeDeadline); err != nil {
			t.Fatalf("SetWriteDeadline: %v", err)
		}
		for _, packetConn := range opener.conns {
			if got := packetConn.lastWriteDeadline(); !got.Equal(writeDeadline) {
				t.Fatalf("socket write deadline = %s, want %s", got, writeDeadline)
			}
		}

		if err := conn.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := conn.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		for _, packetConn := range opener.conns {
			if got := packetConn.closeCount.Load(); got != 1 {
				t.Fatalf("socket close count = %d, want 1", got)
			}
		}
		if got := directTestCacheLen(conn); got != 0 {
			t.Fatalf("cache length after Close = %d, want 0", got)
		}
		if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Read after Close = %v, want net.ErrClosed", err)
		}
		if _, err := conn.Write([]byte{0xff}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Write after Close = %v, want net.ErrClosed", err)
		}
		if sent, err := conn.WritePacket([]byte{0xff}); sent || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("WritePacket after Close = %t, %v; want false, net.ErrClosed", sent, err)
		}
		if err := conn.SetDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("SetDeadline after Close = %v, want net.ErrClosed", err)
		}
	})

	t.Run("close unblocks Read", func(t *testing.T) {
		conn, _ := openFakeDirectUDP(t, Direct{DisableIPv6: true})
		done := make(chan error, 1)
		go func() {
			_, err := conn.Read(make([]byte, 16))
			done <- err
		}()
		if err := conn.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		select {
		case err := <-done:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("Read after Close = %v, want net.ErrClosed", err)
			}
		case <-time.After(time.Second):
			t.Fatal("Close did not unblock Read")
		}
	})

	t.Run("close cancels blocked Write", func(t *testing.T) {
		conn, _ := openFakeDirectUDP(t, Direct{DisableIPv6: true})
		blocking := newBlockingDirectResolver()
		conn.resolver = blocking
		conn.timeout = time.Hour
		packet := directTestPacket(t, directTestDomain(t, "blocked.test", 53), []byte("x"))
		type writeResult struct {
			n   int
			err error
		}
		done := make(chan writeResult, 1)
		go func() {
			n, err := conn.Write(packet)
			done <- writeResult{n: n, err: err}
		}()
		select {
		case <-blocking.started:
		case <-time.After(time.Second):
			t.Fatal("Write did not reach resolver")
		}
		if err := conn.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		select {
		case result := <-done:
			if result.n != 0 || !errors.Is(result.err, net.ErrClosed) {
				t.Fatalf("Write after Close = %d, %v; want 0, net.ErrClosed", result.n, result.err)
			}
		case <-time.After(time.Second):
			t.Fatal("Close did not cancel blocked Write")
		}
		select {
		case <-blocking.finished:
		case <-time.After(time.Second):
			t.Fatal("resolver did not observe Close cancellation")
		}
	})
}

func TestDirectUDPPerFlowCacheIsolation(t *testing.T) {
	resolver := newFakeDirectResolver()
	resolver.setAddrs("same.test", net.IPAddr{IP: net.ParseIP("192.0.2.10")})
	d := Direct{DisableIPv6: true, Resolver: resolver}
	first, _ := openFakeDirectUDP(t, d)
	second, _ := openFakeDirectUDP(t, d)
	packet := directTestPacket(t, directTestDomain(t, "same.test", 53), []byte("x"))
	if _, err := first.Write(packet); err != nil {
		t.Fatalf("first Write: %v", err)
	}
	if _, err := second.Write(packet); err != nil {
		t.Fatalf("second Write: %v", err)
	}
	if got := resolver.callCount("same.test"); got != 2 {
		t.Fatalf("resolver calls = %d, want 2 separate per-flow resolutions", got)
	}
}

func TestDirectDialPolicy(t *testing.T) {
	resolver := newFakeDirectResolver()
	resolver.setAddrs("target.test",
		net.IPAddr{IP: net.ParseIP("2001:db8::10")},
		net.IPAddr{IP: net.ParseIP("192.0.2.10")},
	)
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			d := Direct{
				DisableIPv6: true,
				SourceAddr4: net.ParseIP("127.0.0.1"),
				Resolver:    resolver,
			}
			target := directTestDomain(t, "target.test", 53)
			var gotNetwork, gotAddress string
			var gotLocal net.Addr
			var gotDeadline time.Time
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			dial := func(ctx context.Context, network, address string, local net.Addr) (net.Conn, error) {
				gotNetwork, gotAddress, gotLocal = network, address, local
				gotDeadline, _ = ctx.Deadline()
				return left, nil
			}
			conn, err := d.dialTarget(context.Background(), target, network, 200*time.Millisecond, dial)
			if err != nil || conn != left {
				t.Fatalf("dial = %v, %v; want left, nil", conn, err)
			}
			if gotNetwork != network+"4" || gotAddress != "192.0.2.10:53" {
				t.Fatalf("dial target = %s %s, want %s4 192.0.2.10:53", gotNetwork, gotAddress, network)
			}
			if network == "tcp" {
				local, ok := gotLocal.(*net.TCPAddr)
				if !ok || local.IP.String() != "127.0.0.1" {
					t.Fatalf("TCP local = %#v, want 127.0.0.1", gotLocal)
				}
			} else {
				local, ok := gotLocal.(*net.UDPAddr)
				if !ok || local.IP.String() != "127.0.0.1" {
					t.Fatalf("UDP local = %#v, want 127.0.0.1", gotLocal)
				}
			}
			remaining := time.Until(gotDeadline)
			if remaining <= 100*time.Millisecond || remaining > 200*time.Millisecond {
				t.Fatalf("dial deadline remaining = %s, want about 200ms", remaining)
			}
		})
	}

	t.Run("IP family conflict", func(t *testing.T) {
		called := false
		dial := func(context.Context, string, string, net.Addr) (net.Conn, error) {
			called = true
			return nil, nil
		}
		d := Direct{DisableIPv4: true}
		if _, err := d.dialTarget(context.Background(), directTestIP(t, "192.0.2.1", 53), "tcp", time.Second, dial); err == nil {
			t.Fatal("dial succeeded, want family conflict")
		}
		if called {
			t.Fatal("dial hook called for disabled family")
		}
	})

	for _, tc := range []struct {
		name    string
		timeout time.Duration
	}{
		{name: "zero timeout is fifteen seconds"},
		{name: "negative timeout is fifteen seconds", timeout: -time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			var deadline time.Time
			dial := func(ctx context.Context, _, _ string, _ net.Addr) (net.Conn, error) {
				deadline, _ = ctx.Deadline()
				return left, nil
			}
			if _, err := (Direct{}).dialTarget(context.Background(), directTestIP(t, "192.0.2.1", 53), "tcp", tc.timeout, dial); err != nil {
				t.Fatalf("dial: %v", err)
			}
			remaining := time.Until(deadline)
			if remaining < 14*time.Second || remaining > 15*time.Second {
				t.Fatalf("default deadline remaining = %s, want about 15s", remaining)
			}
		})
	}
}

func TestDirectUDPRealIPv4RoundTripAndSource(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer server.Close()
	d := Direct{DisableIPv6: true, SourceAddr4: net.IPv4(127, 0, 0, 1)}
	conn, err := d.OpenUDP(context.Background())
	if err != nil {
		t.Fatalf("OpenUDP: %v", err)
	}
	defer conn.Close()
	target := directTestIP(t, server.LocalAddr().(*net.UDPAddr).IP.String(), uint16(server.LocalAddr().(*net.UDPAddr).Port))
	if _, err := conn.Write(directTestPacket(t, target, []byte("ping"))); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 128)
	n, source, err := server.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("server ReadFromUDP = %q, %v", buf[:n], err)
	}
	if !source.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("source = %s, want 127.0.0.1", source.IP)
	}
	if _, err := server.WriteToUDP([]byte("pong"), source); err != nil {
		t.Fatalf("server WriteToUDP: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	want := directTestPacket(t, directTestIP(t, server.LocalAddr().(*net.UDPAddr).IP.String(), uint16(server.LocalAddr().(*net.UDPAddr).Port)), []byte("pong"))
	out := make([]byte, len(want))
	read, err := conn.Read(out)
	if err != nil || !bytes.Equal(out[:read], want) {
		t.Fatalf("Read = %x, %v; want %x", out[:read], err, want)
	}
}

func TestDirectUDPDualStackWhenIPv6Available(t *testing.T) {
	probe, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6zero})
	if err != nil {
		t.Skipf("IPv6 unavailable: %v", err)
	}
	_ = probe.Close()

	conn, err := (Direct{}).OpenUDP(context.Background())
	if err != nil {
		t.Fatalf("OpenUDP: %v", err)
	}
	defer conn.Close()
	direct := conn.(*directUDPConn)
	if len(direct.families) != 2 {
		t.Fatalf("families = %d, want IPv4 and IPv6", len(direct.families))
	}
	for _, family := range direct.families {
		udp, ok := family.conn.(*net.UDPConn)
		if !ok {
			t.Fatalf("family socket type = %T, want *net.UDPConn", family.conn)
		}
		local := udp.LocalAddr().(*net.UDPAddr)
		if family.family == directFamily4 && local.IP.To4() == nil {
			t.Fatalf("IPv4 socket bound to %s", local.IP)
		}
		if family.family == directFamily6 && local.IP.To4() != nil {
			t.Fatalf("IPv6 socket bound to %s", local.IP)
		}
	}
}
