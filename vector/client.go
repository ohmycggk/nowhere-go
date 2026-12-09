// Package vector is the Nowhere 3 client. One process uses either TLS or QUIC,
// and the TLS/QUIC handshake offers only ALPN nw3.
package vector

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/ohmycggk/nowhere-go/dgram"
	"github.com/ohmycggk/nowhere-go/flowio"
	"github.com/ohmycggk/nowhere-go/internal/bufpool"
	"github.com/ohmycggk/nowhere-go/morph"
	"github.com/ohmycggk/nowhere-go/qio"
	"github.com/ohmycggk/nowhere-go/runtime"
	"github.com/ohmycggk/nowhere-go/wire"
)

// Config opens a Vector. Set DialQUIC for a QUIC carrier; otherwise DialTCP and
// TLS are required. Exactly one carrier is used.
type Config struct {
	SharedKey    string
	Morph        bool
	MorphCipher  morph.Cipher
	MorphGrade   morph.Grade
	PortalAddr   string
	TLS          *tls.Config
	DialTCP      func(ctx context.Context, addr string) (net.Conn, error)
	DialQUIC     func(ctx context.Context) (qio.Conn, error)
	UploadMbps   int
	DownloadMbps int
	// UDPMode selects addressed UDP socket packets or legacy bare-payload
	// target associations. The zero value is UDPSocket.
	UDPMode wire.UDPMode
	// DatagramOverhead is subtracted from the QUIC datagram size. Morph UDP
	// uses 12 for the unmasked nonce so the prefix counts toward the path MTU.
	DatagramOverhead int
}

// Client opens TCP and UDP flows.
type Client struct {
	creds    *wire.Credentials
	keys     *morph.Keys
	cfg      Config
	rt       runtime.Settings
	up       *flowio.Limiter
	down     *flowio.Limiter
	mu       sync.Mutex
	auth     sync.Cond
	quic     qio.Conn
	router   *dgram.Router
	used0    bool
	opening  bool
	draining bool
	cancel   context.CancelFunc
}

// New validates the shared key and carrier selection.
func New(cfg Config) (*Client, error) {
	if err := wire.ValidateServiceKey(cfg.SharedKey); err != nil {
		return nil, err
	}
	if !cfg.MorphCipher.Valid() {
		return nil, errors.New("cipher must be chacha or aes")
	}
	if !cfg.MorphGrade.Valid() {
		return nil, errors.New("grade must be full or core")
	}
	if !cfg.UDPMode.Valid() {
		return nil, errors.New("udp must be socket or target")
	}
	if cfg.DialQUIC != nil {
		if cfg.DialTCP != nil {
			return nil, errors.New("nw3: vector requires exactly one carrier")
		}
	} else if cfg.DialTCP == nil || cfg.TLS == nil {
		return nil, errors.New("nw3: vector requires exactly one carrier")
	}
	creds, err := wire.NewCredentials(cfg.SharedKey)
	if err != nil {
		return nil, err
	}
	rt, err := runtime.Load(cfg.SharedKey, cfg.Morph && cfg.DialQUIC != nil)
	if err != nil {
		return nil, err
	}
	if cfg.Morph && cfg.DialTCP != nil {
		if err := morph.ValidateTCPPreludeEnv(); err != nil {
			return nil, err
		}
	}
	c := &Client{creds: creds, cfg: cfg, rt: rt, up: flowio.NewMbps(cfg.UploadMbps), down: flowio.NewMbps(cfg.DownloadMbps)}
	if cfg.Morph {
		keys, err := morph.DeriveWithOptions([]byte(cfg.SharedKey), cfg.MorphCipher, cfg.MorphGrade)
		if err != nil {
			return nil, err
		}
		c.keys = &keys
	}
	if cfg.TLS != nil {
		tlsCfg := cfg.TLS.Clone()
		tlsCfg.MinVersion = tls.VersionTLS13
		tlsCfg.MaxVersion = tls.VersionTLS13
		tlsCfg.NextProtos = []string{wire.ALPN}
		tlsCfg.ClientSessionCache = nil
		c.cfg.TLS = tlsCfg
	}
	return c, nil
}

// OpenTCP opens one TCP flow.
func (c *Client) OpenTCP(ctx context.Context, target wire.Target) (net.Conn, error) {
	return c.open(ctx, wire.FlowTCP, c.cfg.UDPMode, target)
}

// OpenUDP opens one addressed UDP socket association. Each Read/Write is one
// complete SOCKS-shaped Address||Payload datagram.
func (c *Client) OpenUDP(ctx context.Context) (net.Conn, error) {
	if c.cfg.UDPMode != wire.UDPSocket {
		return nil, errors.New("nw3: OpenUDP requires udp socket mode")
	}
	return c.open(ctx, wire.FlowUDP, wire.UDPSocket, wire.Target{})
}

// OpenUDPTarget opens one legacy bare-payload UDP association to target.
func (c *Client) OpenUDPTarget(ctx context.Context, target wire.Target) (net.Conn, error) {
	if c.cfg.UDPMode != wire.UDPTarget {
		return nil, errors.New("nw3: OpenUDPTarget requires udp target mode")
	}
	return c.open(ctx, wire.FlowUDP, wire.UDPTarget, target)
}

// Close releases the QUIC connection, if any.
func (c *Client) Close() error {
	c.mu.Lock()
	conn := c.quic
	cancel := c.cancel
	c.quic = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		return conn.CloseWithError(0, "")
	}
	return nil
}

func (c *Client) open(ctx context.Context, kind wire.FlowKind, mode wire.UDPMode, target wire.Target) (net.Conn, error) {
	setupCtx, cancel := context.WithTimeout(ctx, c.rt.FlowSetupTimeout)
	defer cancel()
	if c.cfg.DialQUIC != nil {
		return c.openQUIC(setupCtx, kind, mode, target)
	}
	return c.openTLS(setupCtx, kind, mode, target)
}

func (c *Client) openTLS(ctx context.Context, kind wire.FlowKind, mode wire.UDPMode, target wire.Target) (net.Conn, error) {
	raw, err := c.cfg.DialTCP(ctx, c.cfg.PortalAddr)
	if err != nil {
		return nil, err
	}
	if c.keys != nil {
		wrapped, wrapErr := morph.WrapTCPClient(raw, *c.keys)
		if wrapErr != nil {
			_ = raw.Close()
			return nil, wrapErr
		}
		raw = wrapped
	}
	tlsConn := tls.Client(raw, c.cfg.TLS)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	state := tlsConn.ConnectionState()
	exp, err := exportTLS(state)
	if err != nil || state.NegotiatedProtocol != wire.ALPN || state.Version != tls.VersionTLS13 {
		_ = tlsConn.Close()
		if err == nil {
			err = errors.New("nw3: TLS handshake rejected")
		}
		return nil, err
	}
	clearDeadline := armContextDeadline(ctx, tlsConn)
	defer clearDeadline()
	if err := wire.WriteAuthFrame(tlsConn, c.creds, wire.RoleVector, wire.AuthTLS, exp); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	if err := wire.WriteFlowRequestWithMode(tlsConn, kind, mode, target); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	result, err := wire.ReadSetupResult(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	if result != wire.SetupReady {
		_ = tlsConn.Close()
		return nil, wire.SetupError{Result: result}
	}
	if kind == wire.FlowUDP {
		return newLimitedPacketConn(&uotConn{Conn: tlsConn, socket: mode == wire.UDPSocket}, c.up, c.down), nil
	}
	return newLimitedStreamConn(tlsConn, c.up, c.down), nil
}

func (c *Client) openQUIC(ctx context.Context, kind wire.FlowKind, mode wire.UDPMode, target wire.Target) (net.Conn, error) {
	conn, router, err := c.session(ctx)
	if err != nil {
		return nil, err
	}
	// A UDP flow needs DATAGRAM support; fail before opening a stream rather
	// than falling back to another carrier. Core forbids that fallback.
	if kind == wire.FlowUDP && conn.MaxDatagramSize() <= 0 {
		return nil, errors.New("nw3: portal does not support UDP DATAGRAMs")
	}
	// The first OpenStream is the authentication stream and must be stream 0.
	// Later flows wait until that open has an id, so AuthFrame cannot land on
	// another stream. A failed open does not consume the flag. The wait also
	// ends when the caller's context does, so a cancelled opener cannot pin
	// every later flow.
	c.mu.Lock()
	if c.auth.L == nil {
		c.auth.L = &c.mu
	}
	stop := context.AfterFunc(ctx, func() {
		c.mu.Lock()
		c.auth.Broadcast()
		c.mu.Unlock()
	})
	defer stop()
	for c.opening && ctx.Err() == nil {
		c.auth.Wait()
	}
	if ctx.Err() != nil {
		c.mu.Unlock()
		return nil, ctx.Err()
	}
	first := !c.used0
	if first {
		c.opening = true
	}
	c.mu.Unlock()
	st, err := conn.OpenStream(ctx)
	if first {
		c.mu.Lock()
		c.opening = false
		if err == nil && st.ID() == 0 {
			c.used0 = true
		}
		c.auth.Broadcast()
		c.mu.Unlock()
	}
	if err != nil {
		return nil, err
	}
	if first && st.ID() != 0 {
		_ = st.Close()
		c.failSession()
		return nil, errors.New("nw3: authentication stream was not stream 0")
	}
	clearDeadline := armContextDeadline(ctx, st)
	defer clearDeadline()
	if first {
		exp, err := connExporter(conn)
		if err != nil {
			_ = st.Close()
			return nil, err
		}
		if err := wire.WriteAuthFrame(st, c.creds, wire.RoleVector, wire.AuthQUIC, exp); err != nil {
			_ = st.Close()
			return nil, err
		}
	}
	if err := wire.WriteFlowRequestWithMode(st, kind, mode, target); err != nil {
		_ = st.Close()
		return nil, err
	}
	var flow *dgram.Flow
	var id uint32
	ready := false
	if kind == wire.FlowUDP {
		id, err = wire.UDPFlowID(st.ID(), false)
		if err != nil {
			_ = st.Close()
			// Derived ids are exhausted. Stop this session after a bounded drain
			// and let the next open dial a new one. There is no exhaustion frame.
			go c.drainAndDrop(runtime.DefaultShutdownTimeout)
			return nil, err
		}
		// Install the route before READY so an immediate peer datagram cannot
		// race the control stream and be discarded.
		flow = router.Register(id)
		defer func() {
			if !ready {
				router.Unregister(id)
			}
		}()
	}
	br := bufio.NewReader(st)
	result, err := wire.ReadSetupResult(br)
	if err != nil {
		_ = st.Close()
		c.failSession()
		return nil, err
	}
	if result != wire.SetupReady {
		_ = st.Close()
		return nil, wire.SetupError{Result: result}
	}
	ready = true
	clearDeadline()
	rw := &streamConn{Reader: br, Stream: st, local: addr("quic-local"), remote: conn.RemoteAddr()}
	if kind == wire.FlowTCP {
		return newLimitedStreamConn(rw, c.up, c.down), nil
	}
	done := make(chan struct{})
	pc := &udpConn{PacketConn: &dgram.PacketConn{Router: router, Flow: flow, Done: done}, st: st, socket: mode == wire.UDPSocket}
	go func() {
		var b [1]byte
		_, _ = br.Read(b[:])
		_ = pc.Close()
	}()
	return newLimitedPacketConn(pc, c.up, c.down), nil
}

// drainAndDrop stops admitting on this session, waits out a bounded drain,
// then closes it. A later open dials again and starts new flows only.
func (c *Client) drainAndDrop(bound time.Duration) {
	c.mu.Lock()
	c.draining = true
	c.mu.Unlock()
	timer := time.NewTimer(bound)
	defer timer.Stop()
	<-timer.C
	c.failSession()
}

// failSession drops a broken QUIC session so the next open dials again.
func (c *Client) failSession() {
	c.mu.Lock()
	conn := c.quic
	cancel := c.cancel
	c.quic = nil
	c.router = nil
	c.cancel = nil
	c.used0 = false
	c.draining = false
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		_ = conn.CloseWithError(0, "session")
	}
}

func (c *Client) session(ctx context.Context) (qio.Conn, *dgram.Router, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.quic != nil && c.draining {
		return nil, nil, errors.New("nw3: session draining")
	}
	if c.quic != nil {
		select {
		case <-c.quic.Context().Done():
			if c.cancel != nil {
				c.cancel()
			}
			_ = c.quic.CloseWithError(0, "idle")
			c.quic = nil
			c.router = nil
			c.cancel = nil
			c.used0 = false
			c.draining = false
		default:
			return c.quic, c.router, nil
		}
	}
	conn, err := c.cfg.DialQUIC(ctx)
	if err != nil {
		return nil, nil, err
	}
	if conn.ALPN() != wire.ALPN || conn.TLSVersion() != tls.VersionTLS13 {
		_ = conn.CloseWithError(0, "alpn")
		return nil, nil, errors.New("nw3: QUIC handshake rejected")
	}
	runCtx, cancel := context.WithCancel(context.Background())
	router := dgram.NewRouter(conn, c.rt.QUICUDPQueue)
	router.SetOverhead(c.cfg.DatagramOverhead)
	go router.Run(runCtx)
	c.quic = conn
	c.router = router
	c.cancel = cancel
	return conn, router, nil
}

// armContextDeadline bounds setup I/O by ctx and makes cancellation interrupt
// an in-flight read or write immediately. The returned function disarms the
// callback before clearing the stream deadline.
func armContextDeadline(ctx context.Context, conn interface{ SetDeadline(time.Time) error }) func() {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
		close(done)
	})
	var once sync.Once
	return func() {
		once.Do(func() {
			if !stop() {
				<-done
			}
			_ = conn.SetDeadline(time.Time{})
		})
	}
}

func exportTLS(state tls.ConnectionState) (wire.Exporter, error) {
	var out wire.Exporter
	b, err := state.ExportKeyingMaterial(wire.ExporterLabel, []byte{}, wire.ExporterLen)
	if err != nil {
		return out, err
	}
	if copy(out[:], b) != wire.ExporterLen {
		return out, errors.New("nw3: short exporter")
	}
	return out, nil
}

func connExporter(conn qio.Conn) (wire.Exporter, error) {
	var out wire.Exporter
	b, err := conn.Exporter()
	if err != nil {
		return out, err
	}
	if copy(out[:], b) != wire.ExporterLen {
		return out, errors.New("nw3: short exporter")
	}
	return out, nil
}

type addr string

func (a addr) Network() string { return "nw3" }
func (a addr) String() string  { return string(a) }

type streamConn struct {
	io.Reader
	qio.Stream
	local, remote net.Addr
}

func (c *streamConn) Read(p []byte) (int, error) { return c.Reader.Read(p) }
func (c *streamConn) LocalAddr() net.Addr        { return c.local }
func (c *streamConn) RemoteAddr() net.Addr       { return c.remote }

type limitedConn struct {
	net.Conn
	up, down *flowio.Limiter
	ctx      context.Context
	cancel   context.CancelFunc
	packet   bool
}

func newLimitedStreamConn(conn net.Conn, up, down *flowio.Limiter) *limitedConn {
	ctx, cancel := context.WithCancel(context.Background())
	return &limitedConn{Conn: conn, up: up, down: down, ctx: ctx, cancel: cancel}
}

func newLimitedPacketConn(conn net.Conn, up, down *flowio.Limiter) *limitedConn {
	c := newLimitedStreamConn(conn, up, down)
	c.packet = true
	return c
}

func (c *limitedConn) rateContext() context.Context {
	if c.ctx != nil {
		return c.ctx
	}
	return context.Background()
}

func (c *limitedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if waitErr := c.down.WaitN(c.rateContext(), n); waitErr != nil {
			return n, waitErr
		}
	}
	return n, err
}

type packetValidator interface {
	validPacket([]byte) bool
}

func (c *limitedConn) WritePacket(p []byte) (bool, error) {
	if validator, ok := c.Conn.(packetValidator); ok && !validator.validPacket(p) {
		return false, nil
	}
	if err := c.up.WaitN(c.rateContext(), len(p)); err != nil {
		return false, err
	}
	return flowio.WritePacket(c.Conn, p)
}

func (c *limitedConn) Write(p []byte) (int, error) {
	if !c.packet {
		if err := c.up.WaitN(c.rateContext(), len(p)); err != nil {
			return 0, err
		}
		return c.Conn.Write(p)
	}
	sent, err := c.WritePacket(p)
	if err != nil {
		return 0, err
	}
	if !sent {
		return len(p), nil
	}
	return len(p), nil
}

func (c *limitedConn) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	return c.Conn.Close()
}

const uotFrameLen = 2 + wire.MaxUDPPacket

var uotFramePool = sync.Pool{
	New: func() any { return new([uotFrameLen]byte) },
}

type uotConn struct {
	net.Conn
	socket bool
}

func (c *uotConn) Read(p []byte) (int, error) {
	bp := bufpool.GetUDP()
	defer bufpool.PutUDP(bp)
	for {
		pkt, err := wire.ReadUoTInto(c.Conn, *bp)
		if err != nil {
			return 0, err
		}
		if c.socket {
			if len(pkt) > wire.MaxUDPPacket {
				continue
			}
			if _, _, err := wire.DecodeTarget(pkt); err != nil {
				continue
			}
			if len(p) < len(pkt) {
				return 0, io.ErrShortBuffer
			}
		}
		return copy(p, pkt), nil
	}
}

func (c *uotConn) validPacket(p []byte) bool {
	if !c.socket {
		return true
	}
	if len(p) > wire.MaxUDPPacket {
		return false
	}
	_, _, err := wire.DecodeTarget(p)
	return err == nil
}

func (c *uotConn) WritePacket(p []byte) (bool, error) {
	if !c.validPacket(p) {
		return false, nil
	}
	return writeUoTFrame(c.Conn, p)
}

func (c *uotConn) Write(p []byte) (int, error) {
	sent, err := c.WritePacket(p)
	if err != nil {
		return 0, err
	}
	if !sent {
		return len(p), nil
	}
	return len(p), nil
}

func writeUoTFrame(w io.Writer, p []byte) (bool, error) {
	if len(p) > wire.MaxUDPPacket {
		return false, wire.ErrDatagramTooLarge
	}
	bp := uotFramePool.Get().(*[uotFrameLen]byte)
	defer uotFramePool.Put(bp)
	frame := bp[:2+len(p)]
	binary.BigEndian.PutUint16(frame[:2], uint16(len(p)))
	copy(frame[2:], p)
	return flowio.WritePacket(w, frame)
}

type udpConn struct {
	*dgram.PacketConn
	st     qio.Stream
	socket bool
}

func (c *udpConn) Read(p []byte) (int, error) {
	for {
		var pkt []byte
		select {
		case <-c.Done:
			return 0, io.EOF
		case <-c.Flow.Done():
			return 0, io.EOF
		case pkt = <-c.Flow.C:
		}
		if c.socket {
			if len(pkt) > wire.MaxUDPPacket {
				continue
			}
			if _, _, err := wire.DecodeTarget(pkt); err != nil {
				continue
			}
			if len(p) < len(pkt) {
				return 0, io.ErrShortBuffer
			}
		}
		return copy(p, pkt), nil
	}
}

func (c *udpConn) validPacket(p []byte) bool {
	if !c.socket {
		return true
	}
	if len(p) > wire.MaxUDPPacket {
		return false
	}
	_, _, err := wire.DecodeTarget(p)
	return err == nil
}

func (c *udpConn) WritePacket(p []byte) (bool, error) {
	if !c.validPacket(p) {
		return false, nil
	}
	sent, err := flowio.WritePacket(c.PacketConn, p)
	if c.socket && (errors.Is(err, wire.ErrDatagramTooLarge) || errors.Is(err, wire.ErrFragmentLimit)) {
		return false, nil
	}
	return sent, err
}

func (c *udpConn) Write(p []byte) (int, error) {
	sent, err := c.WritePacket(p)
	if err != nil {
		return 0, err
	}
	if !sent {
		return len(p), nil
	}
	return len(p), nil
}

func (c *udpConn) Close() error {
	_ = c.PacketConn.Close()
	// FIN the control stream before cancelling its read. CLOSE is only a hint.
	_ = c.st.CloseWrite()
	_ = c.st.Close()
	return nil
}
func (c *udpConn) LocalAddr() net.Addr                { return addr("udp") }
func (c *udpConn) RemoteAddr() net.Addr               { return addr("udp") }
func (c *udpConn) SetDeadline(t time.Time) error      { return c.st.SetDeadline(t) }
func (c *udpConn) SetReadDeadline(t time.Time) error  { return c.st.SetReadDeadline(t) }
func (c *udpConn) SetWriteDeadline(t time.Time) error { return c.st.SetWriteDeadline(t) }

// Ensure the connection wrappers expose both stream and packet semantics.
var (
	_ net.Conn            = (*limitedConn)(nil)
	_ flowio.PacketWriter = (*limitedConn)(nil)
	_ flowio.PacketWriter = (*uotConn)(nil)
	_ flowio.PacketWriter = (*udpConn)(nil)
)
