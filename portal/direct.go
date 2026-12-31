package portal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ohmycggk/nowhere-go/internal/udperr"
	"github.com/ohmycggk/nowhere-go/wire"
)

const (
	dialTimeout = 15 * time.Second

	directUDPEndpointCapacity = 64
	directUDPPacketMax        = wire.MaxUDPPacket
)

var (
	errDirectNoUDPFamily          = errors.New("nowhere-go: no UDP address family available")
	errDirectAllUDPFamiliesFailed = errors.New("nowhere-go: all UDP address families failed")
	errDirectNoTargetAddress      = errors.New("nowhere-go: no target address matches the configured address family")
)

// Upstream dials targets for a Portal that is not using Egress. OpenUDP returns
// an addressed packet connection. PacketWriter reports whether each datagram
// was delivered; Write retains the legacy consumed-drop behavior, so Write
// errors are flow-fatal.
type Upstream interface {
	OpenUDP(ctx context.Context) (net.Conn, error)
	DialTCP(ctx context.Context, target wire.Target) (net.Conn, error)
	DialUDP(ctx context.Context, target wire.Target) (net.Conn, error)
}

// Direct dials targets from this process. Its zero value uses both address
// families, wildcard source addresses, 15-second dial timeouts and the default
// resolver. OpenUDP returns an unconnected, packet-oriented connection; each
// Read and Write carries a complete encoded target address followed by payload.
type Direct struct {
	SourceAddr4 net.IP
	SourceAddr6 net.IP
	DisableIPv4 bool
	DisableIPv6 bool

	TCPDialTimeout time.Duration
	UDPDialTimeout time.Duration

	Resolver interface {
		LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
	}
}

// DialTCP dials the target with the configured source, family, resolver and
// timeout policy.
func (d Direct) DialTCP(ctx context.Context, target wire.Target) (net.Conn, error) {
	return d.dialTarget(ctx, target, "tcp", d.TCPDialTimeout, dialDirect)
}

// DialUDP dials a connected UDP socket with the configured source, family,
// resolver and timeout policy.
func (d Direct) DialUDP(ctx context.Context, target wire.Target) (net.Conn, error) {
	return d.dialTarget(ctx, target, "udp", d.UDPDialTimeout, dialDirect)
}

type directDialFunc func(context.Context, string, string, net.Addr) (net.Conn, error)

func dialDirect(ctx context.Context, network, address string, local net.Addr) (net.Conn, error) {
	dialer := &net.Dialer{LocalAddr: local}
	return dialer.DialContext(ctx, network, address)
}

func (d Direct) dialTarget(ctx context.Context, target wire.Target, network string, timeout time.Duration, dial directDialFunc) (net.Conn, error) {
	if err := d.validatePolicy(); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = dialTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	host, err := directTargetHost(target)
	if err != nil {
		return nil, err
	}
	port := strconv.Itoa(int(target.Port))

	if target.IsIP() {
		ip := net.IP(target.Addr.AsSlice())
		family, ok := directIPFamily(ip)
		if !ok {
			return nil, errors.New("nowhere-go: invalid target IP")
		}
		local, err := d.localAddrFor(network, family)
		if err != nil {
			return nil, err
		}
		dialHost := host
		if family == directFamily4 {
			// directIPFamily classifies IPv4-mapped IPv6 as IPv4. Keep the
			// Target representation intact, but dial its unmapped IPv4 form.
			dialHost = ip.To4().String()
		}
		return dial(ctx, network+directFamilySuffix(family), net.JoinHostPort(dialHost, port), local)
	}

	addrs, err := d.resolver().LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, addr := range addrs {
		family, ok := directIPFamily(addr.IP)
		if !ok || !d.familyEnabled(family) {
			continue
		}
		local, err := d.localAddrFor(network, family)
		if err != nil {
			continue
		}
		ip := addr.IP
		if family == directFamily4 {
			ip = ip.To4()
		} else {
			ip = ip.To16()
		}
		dialHost := ip.String()
		if family == directFamily6 && addr.Zone != "" {
			dialHost += "%" + addr.Zone
		}
		conn, err := dial(ctx, network+directFamilySuffix(family), net.JoinHostPort(dialHost, port), local)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errDirectNoTargetAddress
}

func (d Direct) resolver() interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
} {
	if d.Resolver != nil {
		return d.Resolver
	}
	return net.DefaultResolver
}

func (d Direct) validatePolicy() error {
	if d.DisableIPv4 && d.DisableIPv6 {
		return errors.New("nowhere-go: all address families disabled")
	}
	if d.SourceAddr4 != nil && d.SourceAddr4.To4() == nil {
		return errors.New("nowhere-go: SourceAddr4 must be an IPv4 address")
	}
	if d.SourceAddr6 != nil {
		if d.SourceAddr6.To16() == nil || d.SourceAddr6.To4() != nil {
			return errors.New("nowhere-go: SourceAddr6 must be an IPv6 address")
		}
	}
	return nil
}

type directFamily uint8

const (
	directFamily4 directFamily = iota
	directFamily6
)

func directFamilySuffix(family directFamily) string {
	if family == directFamily4 {
		return "4"
	}
	return "6"
}

func directIPFamily(ip net.IP) (directFamily, bool) {
	if ip.To4() != nil {
		return directFamily4, true
	}
	if ip.To16() != nil {
		return directFamily6, true
	}
	return 0, false
}

func (d Direct) familyEnabled(family directFamily) bool {
	if family == directFamily4 {
		return !d.DisableIPv4
	}
	return !d.DisableIPv6
}

func (d Direct) localAddrFor(network string, family directFamily) (net.Addr, error) {
	if !d.familyEnabled(family) {
		return nil, fmt.Errorf("nowhere-go: target address family conflicts with configured policy")
	}
	var source net.IP
	if family == directFamily4 {
		if d.SourceAddr4 != nil {
			source = d.SourceAddr4.To4()
		}
	} else if d.SourceAddr6 != nil {
		source = d.SourceAddr6.To16()
	}
	if source == nil {
		return nil, nil
	}
	if strings.HasPrefix(network, "tcp") {
		return &net.TCPAddr{IP: source}, nil
	}
	return &net.UDPAddr{IP: source}, nil
}

func directTargetHost(target wire.Target) (string, error) {
	if target.Port == 0 {
		return "", errors.New("nowhere-go: zero target port")
	}
	if target.IsIP() {
		if target.Host != "" {
			return "", errors.New("nowhere-go: invalid IP target")
		}
		return target.Addr.String(), nil
	}
	if _, err := wire.NewDomainTarget(target.Host, target.Port); err != nil {
		return "", err
	}
	return target.Host, nil
}

type directUDPListenFunc func(context.Context, string, *net.UDPAddr) (net.PacketConn, error)

// OpenUDP opens one unconnected UDP socket per enabled family. A family that
// cannot be bound is omitted when another family succeeds; if none can be
// bound, OpenUDP fails. IPv6 sockets are always configured as IPv6-only.
func (d Direct) OpenUDP(ctx context.Context) (net.Conn, error) {
	return d.openUDP(ctx, listenDirectUDP)
}

func (d Direct) openUDP(ctx context.Context, listen directUDPListenFunc) (net.Conn, error) {
	if err := d.validatePolicy(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn := newDirectUDPConn(d)
	var bindErrs []error
	for _, family := range []directFamily{directFamily4, directFamily6} {
		if !d.familyEnabled(family) {
			continue
		}
		if err := ctx.Err(); err != nil {
			_ = conn.Close()
			return nil, err
		}
		network := "udp" + directFamilySuffix(family)
		var source net.IP
		if family == directFamily4 {
			source = net.IPv4zero
			if d.SourceAddr4 != nil {
				source = d.SourceAddr4.To4()
			}
		} else {
			source = net.IPv6zero
			if d.SourceAddr6 != nil {
				source = d.SourceAddr6.To16()
			}
		}
		packetConn, err := listen(ctx, network, &net.UDPAddr{IP: source})
		if err != nil {
			bindErrs = append(bindErrs, fmt.Errorf("%s: %w", network, err))
			continue
		}
		conn.families = append(conn.families, &directUDPFamily{family: family, conn: packetConn})
	}
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if len(conn.families) == 0 {
		conn.cancel()
		if len(bindErrs) == 0 {
			return nil, errDirectNoUDPFamily
		}
		return nil, fmt.Errorf("%w: %w", errDirectNoUDPFamily, errors.Join(bindErrs...))
	}
	conn.start()
	return conn, nil
}

type directUDPFamily struct {
	family directFamily
	conn   net.PacketConn
	failed atomic.Bool

	closeOnce sync.Once
	closeErr  error
}

func (f *directUDPFamily) close() error {
	f.closeOnce.Do(func() { f.closeErr = f.conn.Close() })
	return f.closeErr
}

type directUDPCacheKey struct {
	host string
	port uint16
}

type directUDPEndpoint struct {
	key  directUDPCacheKey
	addr *net.UDPAddr
}

type directUDPReadResult struct {
	payload []byte
	source  net.Addr
	err     error
}

type directUDPConn struct {
	families []*directUDPFamily
	readCh   chan directUDPReadResult
	done     chan struct{}
	terminal chan struct{}

	closeOnce sync.Once
	closed    atomic.Bool
	closeErr  error
	receiveWG sync.WaitGroup

	terminalMu  sync.Mutex
	terminalErr error

	writeMu sync.Mutex

	deadlineMu          sync.Mutex
	readDeadline        time.Time
	writeDeadline       time.Time
	readDeadlineChanged chan struct{}
	writeCtx            context.Context
	writeCancel         context.CancelFunc

	cacheMu   sync.Mutex
	endpoints []directUDPEndpoint

	resolver interface {
		LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
	}
	timeout time.Duration
	ctx     context.Context
	cancel  context.CancelFunc
}

func newDirectUDPConn(d Direct) *directUDPConn {
	resolver := d.resolver()
	timeout := d.UDPDialTimeout
	if timeout <= 0 {
		timeout = dialTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	writeCtx, writeCancel := context.WithCancel(ctx)
	return &directUDPConn{
		readCh:              make(chan directUDPReadResult),
		done:                make(chan struct{}),
		terminal:            make(chan struct{}),
		readDeadlineChanged: make(chan struct{}),
		writeCtx:            writeCtx,
		writeCancel:         writeCancel,
		resolver:            resolver,
		timeout:             timeout,
		ctx:                 ctx,
		cancel:              cancel,
	}
}

func (c *directUDPConn) start() {
	c.receiveWG.Add(len(c.families))
	for _, family := range c.families {
		go func(family *directUDPFamily) {
			defer c.receiveWG.Done()
			c.receive(family)
		}(family)
	}
}

func (c *directUDPConn) receive(family *directUDPFamily) {
	buf := make([]byte, directUDPPacketMax)
	for {
		n, source, err := family.conn.ReadFrom(buf)
		if err != nil {
			if c.closed.Load() {
				return
			}
			if isDirectUDPTimeout(err) {
				if !c.deliverRead(directUDPReadResult{err: err}) {
					return
				}
				continue
			}
			if udperr.IsTransient(err) {
				continue
			}
			c.failFamily(family, err)
			return
		}
		if n < 0 || n > len(buf) {
			continue
		}
		payload := append([]byte(nil), buf[:n]...)
		if !c.deliverRead(directUDPReadResult{payload: payload, source: source}) {
			return
		}
	}
}

func (c *directUDPConn) deliverRead(result directUDPReadResult) bool {
	select {
	case c.readCh <- result:
		return true
	case <-c.done:
		return false
	case <-c.terminal:
		return false
	}
}

func (c *directUDPConn) failFamily(family *directUDPFamily, err error) {
	if !family.failed.CompareAndSwap(false, true) {
		return
	}
	_ = family.close()
	c.terminalMu.Lock()
	defer c.terminalMu.Unlock()
	if c.terminalErr != nil || !c.allFamiliesFailedLocked() {
		return
	}
	c.terminalErr = fmt.Errorf("%w: %w", errDirectAllUDPFamiliesFailed, err)
	close(c.terminal)
}

func (c *directUDPConn) allFamiliesFailedLocked() bool {
	if len(c.families) == 0 {
		return true
	}
	for _, family := range c.families {
		if !family.failed.Load() {
			return false
		}
	}
	return true
}

func (c *directUDPConn) terminalError() error {
	select {
	case <-c.terminal:
		c.terminalMu.Lock()
		err := c.terminalErr
		c.terminalMu.Unlock()
		if err != nil {
			return err
		}
		return errDirectAllUDPFamiliesFailed
	default:
		return nil
	}
}

func (c *directUDPConn) Read(p []byte) (int, error) {
	for {
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		if err := c.terminalError(); err != nil {
			return 0, err
		}

		c.deadlineMu.Lock()
		deadline := c.readDeadline
		changed := c.readDeadlineChanged
		c.deadlineMu.Unlock()

		var timer *time.Timer
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(remaining)
			timeout = timer.C
		}

		select {
		case result := <-c.readCh:
			if timer != nil {
				timer.Stop()
			}
			if result.err != nil {
				return 0, result.err
			}
			packet, ok := encodeDirectUDPPacket(result.source, result.payload)
			if !ok {
				continue
			}
			if len(packet) > len(p) {
				return 0, io.ErrShortBuffer
			}
			copy(p, packet)
			return len(packet), nil
		case <-timeout:
			return 0, os.ErrDeadlineExceeded
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-c.terminal:
			if timer != nil {
				timer.Stop()
			}
			return 0, c.terminalError()
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		}
	}
}

func encodeDirectUDPPacket(source net.Addr, payload []byte) ([]byte, bool) {
	addr, ok := source.(*net.UDPAddr)
	if !ok || addr.Port <= 0 || addr.Port > directUDPPacketMax {
		return nil, false
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return nil, false
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	target, err := wire.NewIPTarget(ip, uint16(addr.Port))
	if err != nil {
		return nil, false
	}
	header, err := wire.AppendTarget(nil, target)
	if err != nil || len(header)+len(payload) > directUDPPacketMax {
		return nil, false
	}
	packet := make([]byte, 0, len(header)+len(payload))
	packet = append(packet, header...)
	packet = append(packet, payload...)
	return packet, true
}

// Write preserves net.Conn's consumed-drop compatibility: ordinary per-packet
// failures still consume the whole input. Packet-aware callers should use
// WritePacket to distinguish a successful send from a drop.
func (c *directUDPConn) Write(p []byte) (int, error) {
	sent, err := c.WritePacket(p)
	if err != nil {
		return 0, err
	}
	if !sent {
		return len(p), nil
	}
	return len(p), nil
}

// WritePacket sends one complete addressed UDP datagram. It reports true only
// after a full socket write. Parse, resolution, family and per-packet send
// failures are consumed drops; calls on closed connections and terminal family
// failures return the real terminal error.
func (c *directUDPConn) WritePacket(p []byte) (bool, error) {
	if err := c.writeStateError(); err != nil {
		return false, err
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.writeStateError(); err != nil {
		return false, err
	}
	if len(p) > directUDPPacketMax {
		return false, nil
	}
	target, offset, err := wire.DecodeTarget(p)
	if err != nil {
		return false, nil
	}
	payload := p[offset:]

	c.deadlineMu.Lock()
	parent := c.writeCtx
	deadline := time.Now().Add(c.timeout)
	if !c.writeDeadline.IsZero() && c.writeDeadline.Before(deadline) {
		deadline = c.writeDeadline
	}
	c.deadlineMu.Unlock()
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return false, c.writeStateError()
	}

	if target.IsIP() {
		addr := &net.UDPAddr{
			IP:   net.IP(target.Addr.AsSlice()),
			Port: int(target.Port),
			Zone: target.Addr.Zone(),
		}
		sent, err := c.sendTo(payload, addr, ctx)
		if sent || err != nil {
			return sent, err
		}
		return false, c.writeStateError()
	}

	key := directUDPCacheKey{host: asciiLower(target.Host), port: target.Port}
	c.cacheMu.Lock()
	if index := c.cacheIndexLocked(key); index >= 0 {
		entry := c.endpoints[index]
		if c.endpointLive(entry.addr) {
			c.moveToFrontLocked(index)
			c.cacheMu.Unlock()
			sent, err := c.sendTo(payload, entry.addr, ctx)
			if sent || err != nil {
				return sent, err
			}
			return false, c.writeStateError()
		}
		c.removeIndexLocked(index)
	}
	c.cacheMu.Unlock()

	addrs, err := c.resolver.LookupIPAddr(ctx, target.Host)
	if err != nil {
		return false, c.writeStateError()
	}
	for _, resolved := range addrs {
		family, ok := directIPFamily(resolved.IP)
		if !ok {
			continue
		}
		ip := resolved.IP
		if family == directFamily4 {
			ip = ip.To4()
		} else {
			ip = ip.To16()
		}
		addr := &net.UDPAddr{IP: ip, Port: int(target.Port)}
		if family == directFamily6 {
			addr.Zone = resolved.Zone
		}
		sent, err := c.sendTo(payload, addr, ctx)
		if sent {
			c.insertEndpoint(key, addr)
			return true, nil
		}
		if err != nil {
			return false, err
		}
	}
	return false, c.writeStateError()
}

func (c *directUDPConn) writeStateError() error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.terminalError()
}

// sendTo performs one packet attempt. Every per-packet deadline or socket
// failure is a consumed drop unless the connection has closed or all families
// have failed, in which case the real terminal error is returned.
func (c *directUDPConn) sendTo(payload []byte, addr *net.UDPAddr, ctx context.Context) (bool, error) {
	if err := c.writeStateError(); err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, c.writeStateError()
	}
	family := c.familyForAddr(addr)
	if family == nil || family.failed.Load() {
		return false, c.writeStateError()
	}
	deadline, _ := ctx.Deadline()
	restore, err := c.applyWriteDeadline(family, deadline)
	if err != nil {
		return false, c.writeStateError()
	}
	defer restore()
	if err := ctx.Err(); err != nil {
		return false, c.writeStateError()
	}
	n, err := family.conn.WriteTo(payload, addr)
	if err != nil || n != len(payload) {
		return false, c.writeStateError()
	}
	return true, nil
}

func (c *directUDPConn) applyWriteDeadline(family *directUDPFamily, deadline time.Time) (func(), error) {
	c.deadlineMu.Lock()
	effective := deadline
	if !c.writeDeadline.IsZero() && (effective.IsZero() || c.writeDeadline.Before(effective)) {
		effective = c.writeDeadline
	}
	err := family.conn.SetWriteDeadline(effective)
	c.deadlineMu.Unlock()
	if err != nil {
		return nil, err
	}
	return func() {
		c.deadlineMu.Lock()
		_ = family.conn.SetWriteDeadline(c.writeDeadline)
		c.deadlineMu.Unlock()
	}, nil
}

func (c *directUDPConn) familyForAddr(addr *net.UDPAddr) *directUDPFamily {
	if addr == nil {
		return nil
	}
	family, ok := directIPFamily(addr.IP)
	if !ok {
		return nil
	}
	for _, candidate := range c.families {
		if candidate.family == family && !candidate.failed.Load() {
			return candidate
		}
	}
	return nil
}

func (c *directUDPConn) endpointLive(addr *net.UDPAddr) bool {
	return c.familyForAddr(addr) != nil
}

func (c *directUDPConn) cacheIndexLocked(key directUDPCacheKey) int {
	for index, entry := range c.endpoints {
		if entry.key == key {
			return index
		}
	}
	return -1
}

func (c *directUDPConn) moveToFrontLocked(index int) {
	if index <= 0 {
		return
	}
	entry := c.endpoints[index]
	copy(c.endpoints[1:index+1], c.endpoints[:index])
	c.endpoints[0] = entry
}

func (c *directUDPConn) removeIndexLocked(index int) {
	copy(c.endpoints[index:], c.endpoints[index+1:])
	c.endpoints[len(c.endpoints)-1] = directUDPEndpoint{}
	c.endpoints = c.endpoints[:len(c.endpoints)-1]
}

func (c *directUDPConn) insertEndpoint(key directUDPCacheKey, addr *net.UDPAddr) {
	ip := append(net.IP(nil), addr.IP...)
	entry := directUDPEndpoint{key: key, addr: &net.UDPAddr{IP: ip, Port: addr.Port, Zone: addr.Zone}}
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.closed.Load() {
		return
	}
	if index := c.cacheIndexLocked(key); index >= 0 {
		c.removeIndexLocked(index)
	}
	if len(c.endpoints) >= directUDPEndpointCapacity {
		c.removeIndexLocked(len(c.endpoints) - 1)
	}
	c.endpoints = append(c.endpoints, directUDPEndpoint{})
	copy(c.endpoints[1:], c.endpoints[:len(c.endpoints)-1])
	c.endpoints[0] = entry
}

func asciiLower(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		ch := value[i]
		if ch >= 'A' && ch <= 'Z' {
			ch += 'a' - 'A'
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func (c *directUDPConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *directUDPConn) SetReadDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	c.deadlineMu.Lock()
	c.readDeadline = t
	close(c.readDeadlineChanged)
	c.readDeadlineChanged = make(chan struct{})
	c.deadlineMu.Unlock()
	return nil
}

func (c *directUDPConn) SetWriteDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	c.deadlineMu.Lock()
	c.writeDeadline = t
	// A deadline change conservatively abandons any in-flight domain write.
	// Canceling the generation also wakes a cache-miss lookup when the new
	// deadline extends the old one; the next write uses a fresh context.
	c.writeCancel()
	c.writeCtx, c.writeCancel = context.WithCancel(c.ctx)
	var firstErr error
	for _, family := range c.families {
		if family.failed.Load() {
			continue
		}
		if err := family.conn.SetWriteDeadline(t); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
			firstErr = err
		}
	}
	c.deadlineMu.Unlock()
	return firstErr
}

func (c *directUDPConn) LocalAddr() net.Addr {
	if len(c.families) == 0 {
		return nil
	}
	return c.families[0].conn.LocalAddr()
}

func (c *directUDPConn) RemoteAddr() net.Addr { return nil }

func (c *directUDPConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.cancel()
		close(c.done)
		c.cacheMu.Lock()
		c.endpoints = nil
		c.cacheMu.Unlock()
		var errs []error
		for _, family := range c.families {
			if err := family.close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		c.receiveWG.Wait()
		c.closeErr = errors.Join(errs...)
	})
	return c.closeErr
}

func isDirectUDPTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
