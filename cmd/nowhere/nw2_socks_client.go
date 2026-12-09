package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/ohmycggk/nowhere-go/internal/udperr"
	"github.com/ohmycggk/nowhere-go/nw2/wire"
	nw3wire "github.com/ohmycggk/nowhere-go/wire"
)

const socksUDPBufferSize = 3 + 65535

var (
	socksUDPReadBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, socksUDPBufferSize)
			return &b
		},
	}
	socksUDPWriteBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, socksUDPBufferSize)
			return &b
		},
	}
)

func getSocksUDPBuffer(pool *sync.Pool) (*[]byte, []byte) {
	bp := pool.Get().(*[]byte)
	return bp, (*bp)[:socksUDPBufferSize]
}

// socksDialer is a Portal outbound Dialer that sends all TCP and UDP target
// traffic through a SOCKS5 proxy. There is no direct fallback.
type socksDialer struct {
	addr string
	user string
	pass string
	fd   familyDialer
}

func (s *socksDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
		return s.dialTCP(ctx, address)
	case "udp", "udp4", "udp6":
		return s.dialUDP(ctx, address)
	default:
		return nil, fmt.Errorf("socks outbound: unsupported network %s", network)
	}
}

func (s *socksDialer) dialTCP(ctx context.Context, address string) (net.Conn, error) {
	target, err := parseDialTarget(address)
	if err != nil {
		return nil, err
	}
	conn, err := s.fd.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if err := socksClientHandshake(conn, s.user, s.pass); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := socksClientCommand(conn, socksCmdConnect, target); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (s *socksDialer) dialUDP(ctx context.Context, address string) (net.Conn, error) {
	target, err := parseDialTarget(address)
	if err != nil {
		return nil, err
	}
	control, udp, err := s.dialUDPAssociation(ctx)
	if err != nil {
		return nil, err
	}
	return &socksUDPConn{control: control, udp: udp, target: target}, nil
}

// dialUDPAssociation performs one SOCKS5 UDP ASSOCIATE and returns the raw
// control and relay connections. Callers decide whether the Flow is addressed
// socket mode or legacy target mode.
func (s *socksDialer) dialUDPAssociation(ctx context.Context) (net.Conn, net.Conn, error) {
	control, err := s.fd.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return nil, nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = control.SetDeadline(dl)
	}
	ok := false
	defer func() {
		if !ok {
			_ = control.Close()
		}
	}()
	if err := socksClientHandshake(control, s.user, s.pass); err != nil {
		return nil, nil, err
	}
	unspec := unspecifiedTarget(control.RemoteAddr())
	bindHost, bindPort, err := socksClientUDPAssociate(control, unspec)
	if err != nil {
		return nil, nil, err
	}
	if ip := net.ParseIP(bindHost); ip != nil && ip.IsUnspecified() {
		proxyHost, _, splitErr := net.SplitHostPort(s.addr)
		if splitErr == nil {
			bindHost = proxyHost
		}
	}
	relay := net.JoinHostPort(bindHost, strconv.Itoa(bindPort))
	udp, err := s.fd.DialContext(ctx, "udp", relay)
	if err != nil {
		return nil, nil, err
	}
	_ = control.SetDeadline(time.Time{})
	ok = true
	return control, udp, nil
}

func unspecifiedTarget(proxy net.Addr) []byte {
	host, _, _ := net.SplitHostPort(proxy.String())
	ip := net.ParseIP(host)
	if ip != nil && ip.To4() == nil {
		return []byte{socksAtypIPv6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	}
	return []byte{socksAtypIPv4, 0, 0, 0, 0, 0, 0}
}

func parseDialTarget(address string) (wire.Target, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return wire.Target{}, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return wire.Target{}, fmt.Errorf("invalid target port")
	}
	if ip := net.ParseIP(host); ip != nil {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return wire.Target{}, fmt.Errorf("invalid ip target")
		}
		return wire.NewIPTarget(addr.Unmap(), uint16(port))
	}
	return wire.NewDomainTarget(host, uint16(port))
}

func socksClientHandshake(rw io.ReadWriter, user, pass string) error {
	method := byte(socksAuthNone)
	if user != "" {
		method = socksAuthPass
	}
	if _, err := rw.Write([]byte{socksVer5, 1, method}); err != nil {
		return err
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(rw, rep); err != nil {
		return err
	}
	if rep[0] != socksVer5 || rep[1] != method {
		return fmt.Errorf("socks proxy rejected auth method")
	}
	if method == socksAuthPass {
		ubuf := []byte(user)
		pbuf := []byte(pass)
		req := make([]byte, 0, 3+len(ubuf)+len(pbuf))
		req = append(req, 0x01, byte(len(ubuf)))
		req = append(req, ubuf...)
		req = append(req, byte(len(pbuf)))
		req = append(req, pbuf...)
		if _, err := rw.Write(req); err != nil {
			return err
		}
		authRep := make([]byte, 2)
		if _, err := io.ReadFull(rw, authRep); err != nil {
			return err
		}
		if authRep[1] != 0 {
			return fmt.Errorf("socks proxy authentication failed")
		}
	}
	return nil
}

func socksClientCommand(rw io.ReadWriter, cmd byte, target wire.Target) error {
	addr, err := wire.EncodeTarget(target)
	if err != nil {
		return err
	}
	req := append([]byte{socksVer5, cmd, 0x00}, addr...)
	if _, err := rw.Write(req); err != nil {
		return err
	}
	_, _, _, err = socksReadBind(rw)
	return err
}

func socksClientUDPAssociate(rw io.ReadWriter, atypAddr []byte) (host string, port int, err error) {
	req := append([]byte{socksVer5, socksCmdUDP, 0x00}, atypAddr...)
	if _, err := rw.Write(req); err != nil {
		return "", 0, err
	}
	rep, host, port, err := socksReadBind(rw)
	if err != nil {
		return "", 0, err
	}
	if rep != 0 {
		return "", 0, fmt.Errorf("socks udp associate failed: reply %d", rep)
	}
	if port == 0 {
		return "", 0, fmt.Errorf("socks udp associate returned port 0")
	}
	return host, port, nil
}

func socksReadBind(r io.Reader) (rep byte, host string, port int, err error) {
	hdr := make([]byte, 4)
	if _, err = io.ReadFull(r, hdr); err != nil {
		return 0, "", 0, err
	}
	if hdr[0] != socksVer5 {
		return 0, "", 0, fmt.Errorf("invalid socks reply")
	}
	rep = hdr[1]
	if rep != 0 {
		// Drain the bind address so the connection stays well-formed.
		_, _, _ = readSOCKSAddr(r, hdr[3])
		return rep, "", 0, fmt.Errorf("socks command failed: reply %d", rep)
	}
	host, port, err = readSOCKSAddr(r, hdr[3])
	return rep, host, port, err
}

func readSOCKSAddr(r io.Reader, atyp byte) (host string, port int, err error) {
	var addr []byte
	switch atyp {
	case socksAtypIPv4:
		addr = make([]byte, 4+2)
	case socksAtypIPv6:
		addr = make([]byte, 16+2)
	case socksAtypDomain:
		l := make([]byte, 1)
		if _, err = io.ReadFull(r, l); err != nil {
			return "", 0, err
		}
		addr = make([]byte, int(l[0])+2)
	default:
		return "", 0, fmt.Errorf("unsupported socks atyp %d", atyp)
	}
	if _, err = io.ReadFull(r, addr); err != nil {
		return "", 0, err
	}
	port = int(binary.BigEndian.Uint16(addr[len(addr)-2:]))
	switch atyp {
	case socksAtypIPv4:
		host = net.IP(addr[:4]).String()
	case socksAtypIPv6:
		host = net.IP(addr[:16]).String()
	case socksAtypDomain:
		host = string(addr[:len(addr)-2])
	}
	return host, port, nil
}

type socksUDPConn struct {
	control net.Conn
	udp     net.Conn
	target  wire.Target
}

func (c *socksUDPConn) Read(p []byte) (int, error) {
	bp, buf := getSocksUDPBuffer(&socksUDPReadBufPool)
	defer socksUDPReadBufPool.Put(bp)
	n, err := c.udp.Read(buf)
	if err != nil {
		return 0, err
	}
	_, payload, err := decodeSocksUDP(buf[:n])
	if err != nil {
		return 0, err
	}
	return copy(p, payload), nil
}

func (c *socksUDPConn) Write(p []byte) (int, error) {
	addr, err := wire.EncodeTarget(c.target)
	if err != nil {
		return 0, err
	}
	size := 3 + len(addr) + len(p)
	var pkt []byte
	if size <= socksUDPBufferSize {
		bp, buf := getSocksUDPBuffer(&socksUDPWriteBufPool)
		defer socksUDPWriteBufPool.Put(bp)
		pkt = buf[:size]
	} else {
		pkt = make([]byte, size)
	}
	pkt[0], pkt[1], pkt[2] = 0, 0, 0
	copy(pkt[3:], addr)
	copy(pkt[3+len(addr):], p)
	if _, err := c.udp.Write(pkt); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socksUDPConn) Close() error {
	err := c.udp.Close()
	_ = c.control.Close()
	return err
}

func (c *socksUDPConn) LocalAddr() net.Addr  { return c.udp.LocalAddr() }
func (c *socksUDPConn) RemoteAddr() net.Addr { return c.udp.RemoteAddr() }

func (c *socksUDPConn) SetDeadline(t time.Time) error {
	_ = c.control.SetDeadline(t)
	return c.udp.SetDeadline(t)
}
func (c *socksUDPConn) SetReadDeadline(t time.Time) error {
	return c.udp.SetReadDeadline(t)
}
func (c *socksUDPConn) SetWriteDeadline(t time.Time) error {
	return c.udp.SetWriteDeadline(t)
}

var errSocksUDPControlData = errors.New("unexpected socks udp control data")

// socksAddressedUDPConn is one SOCKS5 UDP Association used by an addressed
// Nowhere UDP Flow. The control connection is monitored independently so its
// EOF, unexpected data, or a local Close unblocks a relay Read immediately.
type socksAddressedUDPConn struct {
	control net.Conn
	udp     net.Conn
	done    chan struct{}

	mu       sync.RWMutex
	closed   bool
	terminal error
}

func newSocksAddressedUDPConn(control, udp net.Conn) *socksAddressedUDPConn {
	c := &socksAddressedUDPConn{control: control, udp: udp, done: make(chan struct{})}
	go c.monitorControl()
	return c
}

func (c *socksAddressedUDPConn) monitorControl() {
	var b [1]byte
	n, err := c.control.Read(b[:])
	var terminal error
	switch {
	case n > 0:
		terminal = errSocksUDPControlData
	case errors.Is(err, io.EOF):
		terminal = io.EOF
	case err != nil:
		terminal = err
	default:
		terminal = io.ErrUnexpectedEOF
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.terminal = terminal
	close(c.done)
	c.mu.Unlock()
	_ = c.udp.Close()
}

func (c *socksAddressedUDPConn) readError(fallback error) error {
	c.mu.RLock()
	terminal := c.terminal
	c.mu.RUnlock()
	if terminal != nil {
		return terminal
	}
	return fallback
}

func (c *socksAddressedUDPConn) Read(p []byte) (int, error) {
	bp, buf := getSocksUDPBuffer(&socksUDPReadBufPool)
	defer socksUDPReadBufPool.Put(bp)
	for {
		n, err := c.udp.Read(buf)
		if err != nil {
			if udperr.IsTransient(err) {
				continue
			}
			return 0, c.readError(err)
		}
		if n < 3 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			// Fragmented and malformed relay datagrams are local packet loss.
			// Keep reading until a valid datagram or terminal event.
			continue
		}
		body := buf[3:n]
		if _, _, err := nw3wire.DecodeTarget(body); err != nil {
			continue
		}
		if len(body) > len(p) {
			return 0, io.ErrShortBuffer
		}
		return copy(p, body), nil
	}
}

func (c *socksAddressedUDPConn) writeState() (bool, error) {
	c.mu.RLock()
	closed, terminal := c.closed, c.terminal
	c.mu.RUnlock()
	if !closed {
		return false, nil
	}
	if terminal != nil {
		return true, terminal
	}
	return true, net.ErrClosed
}

// WritePacket sends one addressed SOCKS UDP datagram. A consumed drop is
// reported as false,nil so callers can keep the Flow's idle deadline unchanged;
// only a closed control connection or another terminal event is an error.
func (c *socksAddressedUDPConn) WritePacket(p []byte) (bool, error) {
	if closed, err := c.writeState(); closed {
		return false, err
	}
	if len(p) > 65535 {
		return false, nil
	}
	if _, _, err := nw3wire.DecodeTarget(p); err != nil {
		return false, nil
	}
	bp, buf := getSocksUDPBuffer(&socksUDPWriteBufPool)
	defer socksUDPWriteBufPool.Put(bp)
	pkt := buf[:3+len(p)]
	pkt[0], pkt[1], pkt[2] = 0, 0, 0
	copy(pkt[3:], p)
	n, err := c.udp.Write(pkt)
	if closed, terminal := c.writeState(); closed {
		return false, terminal
	}
	if err != nil || n != len(pkt) {
		// Invalid, short, and ordinary relay send failures drop this datagram
		// without terminating the Flow. The next datagram may still arrive.
		return false, nil
	}
	return true, nil
}

func (c *socksAddressedUDPConn) Write(p []byte) (int, error) {
	if _, err := c.WritePacket(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *socksAddressedUDPConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.terminal = net.ErrClosed
		close(c.done)
	}
	c.mu.Unlock()
	err := c.udp.Close()
	_ = c.control.Close()
	return err
}

func (c *socksAddressedUDPConn) LocalAddr() net.Addr  { return c.udp.LocalAddr() }
func (c *socksAddressedUDPConn) RemoteAddr() net.Addr { return c.udp.RemoteAddr() }

func (c *socksAddressedUDPConn) SetDeadline(t time.Time) error {
	return c.udp.SetDeadline(t)
}
func (c *socksAddressedUDPConn) SetReadDeadline(t time.Time) error {
	return c.udp.SetReadDeadline(t)
}
func (c *socksAddressedUDPConn) SetWriteDeadline(t time.Time) error {
	return c.udp.SetWriteDeadline(t)
}
