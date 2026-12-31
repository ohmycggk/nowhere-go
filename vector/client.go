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
	SharedKey   string
	Morph       bool
	MorphCipher morph.Cipher
	MorphGrade  morph.Grade
	PortalAddr  string
	TLS         *tls.Config
	// Ember enables the demand-driven TLS standby inventory. It is ignored
	// for QUIC; probes set it false to measure one cold setup.
	Ember        bool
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

var errClientClosed = errors.New("nw3: client closed")

// SetupReadError marks a failure while reading the one-byte SetupResult. Its
// text is unchanged so existing callers keep their diagnostics, while toolbox
// probes can distinguish this protocol stage from dial and TLS handshake I/O.
type SetupReadError struct{ Err error }

func (e *SetupReadError) Error() string { return e.Err.Error() }
func (e *SetupReadError) Unwrap() error { return e.Err }

// Client opens TCP and UDP flows.
type Client struct {
	creds *wire.Credentials
	keys  *morph.Keys
	cfg   Config
	rt    runtime.Settings
	up    *flowio.Limiter
	down  *flowio.Limiter
	ember *ember

	lifeCtx    context.Context
	cancelLife context.CancelFunc
	closeOnce  sync.Once
	closeErr   error

	mu       sync.Mutex
	quic     qio.Conn
	quicSess *quicSession
	router   *dgram.Router
	used0    bool
	opening  chan struct{}
	openingS *quicSession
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
	lifeCtx, cancelLife := context.WithCancel(context.Background())
	c := &Client{
		creds: creds, cfg: cfg, rt: rt,
		up: flowio.NewMbps(cfg.UploadMbps), down: flowio.NewMbps(cfg.DownloadMbps),
		lifeCtx: lifeCtx, cancelLife: cancelLife,
	}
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
	if cfg.Ember && cfg.DialTCP != nil {
		c.ember = newEmber(rt, c.prepareTLS)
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

// Close cancels setup and standby work, then releases the QUIC connection,
// if any. It is safe to call more than once.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.cancelLife()
		c.mu.Lock()
		conn := c.quic
		sess := c.quicSess
		openingS := c.openingS
		opening := c.opening
		cancel := c.cancel
		c.quic = nil
		c.quicSess = nil
		c.router = nil
		c.used0 = false
		c.openingS = nil
		if sess != nil {
			sess.closed = true
		}
		if openingS != nil {
			openingS.closed = true
		}
		if c.opening != nil {
			c.opening = nil
			close(opening)
		}
		c.mu.Unlock()
		if c.ember != nil {
			c.ember.close(time.Now().Add(c.rt.ShutdownTimeout))
		}
		if cancel != nil {
			cancel()
		}
		if sess != nil {
			c.closeStreams(sess)
		}
		if openingS != nil {
			c.closeStreams(openingS)
			if openingS.cancel != nil {
				openingS.cancel()
			}
			_ = openingS.conn.CloseWithError(0, "closed")
		}
		if conn != nil {
			c.closeErr = conn.CloseWithError(0, "")
		}
	})
	return c.closeErr
}

func (c *Client) open(ctx context.Context, kind wire.FlowKind, mode wire.UDPMode, target wire.Target) (net.Conn, error) {
	if c.lifeCtx.Err() != nil {
		return nil, errClientClosed
	}
	setupCtx, cancel := context.WithTimeout(ctx, c.rt.FlowSetupTimeout)
	stop := context.AfterFunc(c.lifeCtx, cancel)
	defer cancel()
	defer stop()
	if c.cfg.DialQUIC != nil {
		return c.openQUIC(setupCtx, kind, mode, target)
	}
	return c.openTLS(setupCtx, kind, mode, target)
}

func (c *Client) openTLS(ctx context.Context, kind wire.FlowKind, mode wire.UDPMode, target wire.Target) (net.Conn, error) {
	if c.ember != nil {
		if conn, publication, _, ok := c.ember.claim(); ok {
			return c.openTLSClaimed(ctx, conn, publication, kind, mode, target)
		}
	}
	return c.openTLSCold(ctx, kind, mode, target, true)
}

// prepareTLS completes the cold connection through AuthFrame. It deliberately
// stops before FlowRequest: Ember may keep this authenticated connection in its
// FIFO, and there is no authentication acknowledgement on the wire.
func (c *Client) prepareTLS(ctx context.Context) (net.Conn, error) {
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
		hardCloseConn(tlsConn)
		return nil, err
	}
	state := tlsConn.ConnectionState()
	exp, err := exportTLS(state)
	if err != nil || state.NegotiatedProtocol != wire.ALPN || state.Version != tls.VersionTLS13 {
		hardCloseConn(tlsConn)
		if err == nil {
			err = errors.New("nw3: TLS handshake rejected")
		}
		return nil, err
	}
	clearDeadline := armContextDeadline(ctx, tlsConn)
	if err := wire.WriteAuthFrame(tlsConn, c.creds, wire.RoleVector, wire.AuthTLS, exp); err != nil {
		hardCloseConn(tlsConn)
		clearDeadline()
		return nil, err
	}
	clearDeadline()
	if c.lifeCtx.Err() != nil {
		hardCloseConn(tlsConn)
		return nil, errClientClosed
	}
	return tlsConn, nil
}

func (c *Client) openTLSCold(ctx context.Context, kind wire.FlowKind, mode wire.UDPMode, target wire.Target, count bool) (net.Conn, error) {
	conn, err := c.prepareTLS(ctx)
	if err != nil {
		return nil, err
	}
	clearDeadline := armContextDeadline(ctx, conn)
	if err := wire.WriteFlowRequestWithMode(conn, kind, mode, target); err != nil {
		clearDeadline()
		hardCloseConn(conn)
		return nil, err
	}
	if count {
		c.countDemand()
	}
	result, err := wire.ReadSetupResult(conn)
	clearDeadline()
	if err != nil {
		hardCloseConn(conn)
		if c.lifeCtx.Err() != nil {
			return nil, errClientClosed
		}
		return nil, &SetupReadError{Err: err}
	}
	return c.finishTLS(conn, kind, mode, result)
}

func (c *Client) openTLSClaimed(ctx context.Context, conn net.Conn, publication uint64, kind wire.FlowKind, mode wire.UDPMode, target wire.Target) (net.Conn, error) {
	if c.lifeCtx.Err() != nil {
		c.ember.invalidate(publication)
		hardCloseConn(conn)
		return nil, errClientClosed
	}
	clearDeadline := armContextDeadline(ctx, conn)
	if err := wire.WriteFlowRequestWithMode(conn, kind, mode, target); err != nil {
		clearDeadline()
		c.ember.invalidate(publication)
		hardCloseConn(conn)
		return nil, err
	}
	c.countDemand()
	result, err := wire.ReadSetupResult(conn)
	clearDeadline()
	if err != nil {
		// Transport, I/O and timeout failures invalidate the claim-time
		// watermark. A pure protocol parse error must not retire healthy peers.
		if !errors.Is(err, wire.ErrInvalidSetupResult) {
			c.ember.invalidate(publication)
		}
		hardCloseConn(conn)
		if c.lifeCtx.Err() != nil {
			return nil, errClientClosed
		}
		return nil, &SetupReadError{Err: err}
	}
	if result == wire.SetupInvalidRequest {
		// A stale claimed connection gets one cold retry inside the original
		// setup deadline. It does not contribute a second demand credit.
		hardCloseConn(conn)
		return c.openTLSCold(ctx, kind, mode, target, false)
	}
	return c.finishTLS(conn, kind, mode, result)
}

// countDemand is called only after a real TLS FlowRequest has been written and
// flushed. Ember owns the monotonic gap and credit update under its state lock.
func (c *Client) countDemand() {
	if c.ember == nil {
		return
	}
	c.ember.recordDemand(time.Now())
}

func (c *Client) finishTLS(conn net.Conn, kind wire.FlowKind, mode wire.UDPMode, result wire.SetupResult) (net.Conn, error) {
	if c.lifeCtx.Err() != nil {
		hardCloseConn(conn)
		return nil, errClientClosed
	}
	if result != wire.SetupReady {
		hardCloseConn(conn)
		return nil, wire.SetupError{Result: result}
	}
	if kind == wire.FlowUDP {
		return newLimitedPacketConn(&uotConn{Conn: conn, socket: mode == wire.UDPSocket}, c.up, c.down), nil
	}
	return newLimitedStreamConn(conn, c.up, c.down), nil
}

func (c *Client) openQUIC(ctx context.Context, kind wire.FlowKind, mode wire.UDPMode, target wire.Target) (net.Conn, error) {
	sess, st, first, err := c.acquireQUIC(ctx, kind)
	if err != nil {
		return nil, err
	}
	conn, router := sess.conn, sess.router
	defer c.setupDone(sess)
	if !sess.addStream(st) {
		_ = st.Close()
		return nil, errors.New("nw3: QUIC session closed")
	}
	ready := false
	defer func() {
		if !ready {
			_ = st.Close()
			sess.removeStream(st.ID())
		}
	}()
	clearDeadline := armContextDeadline(ctx, st)
	defer clearDeadline()
	if first {
		exp, err := connExporter(conn)
		if err != nil {
			return nil, err
		}
		if err := wire.WriteAuthFrame(st, c.creds, wire.RoleVector, wire.AuthQUIC, exp); err != nil {
			return nil, err
		}
	}
	var flow *dgram.Flow
	var id uint32
	if kind == wire.FlowUDP {
		// Derive and install the route before writing the request or publishing
		// the session, so a fast peer response cannot race route registration.
		id, err = wire.UDPFlowID(st.ID(), false)
		if err != nil {
			// Derived ids are exhausted. Stop this session after a bounded drain
			// and let the next open dial a new one. There is no exhaustion frame.
			go c.drainAndDrop(sess, c.rt.ShutdownTimeout)
			return nil, err
		}
		flow = router.Register(id)
		defer func() {
			if !ready {
				router.Unregister(id)
			}
		}()
	}
	if err := wire.WriteFlowRequestWithMode(st, kind, mode, target); err != nil {
		return nil, err
	}
	if first && !c.publishQUIC(sess) {
		return nil, errors.New("nw3: QUIC session closed during setup")
	}
	br := bufio.NewReader(st)
	result, err := wire.ReadSetupResult(br)
	if err != nil {
		if c.lifeCtx.Err() != nil {
			return nil, errClientClosed
		}
		return nil, &SetupReadError{Err: err}
	}
	// Any parsed setup result authenticates the Portal. Rejections confirm the
	// connection just like READY and release only this stream and UDP route.
	c.confirmQUIC(sess)
	if result != wire.SetupReady {
		return nil, wire.SetupError{Result: result}
	}
	ready = true
	clearDeadline()
	if c.lifeCtx.Err() != nil {
		ready = false
		_ = st.Close()
		return nil, errClientClosed
	}
	rw := &streamConn{Reader: br, Stream: st, local: addr("quic-local"), remote: conn.RemoteAddr(), onClose: func() { sess.removeStream(st.ID()) }}
	if kind == wire.FlowTCP {
		return newLimitedStreamConn(rw, c.up, c.down), nil
	}
	done := make(chan struct{})
	pc := &udpConn{PacketConn: &dgram.PacketConn{Router: router, Flow: flow, Done: done}, st: st, socket: mode == wire.UDPSocket, onClose: func() { sess.removeStream(st.ID()) }}
	go func() {
		var b [1]byte
		_, _ = br.Read(b[:])
		_ = pc.Close()
	}()
	return newLimitedPacketConn(pc, c.up, c.down), nil
}

// quicSession owns one authenticated-or-authenticating carrier. pending counts
// setup operations which have acquired the session but have not returned.
// Until the first legal SetupResult, the last pending operation to leave owns
// closing the session and removing it from the cache.
type quicSession struct {
	conn        qio.Conn
	router      *dgram.Router
	cancel      context.CancelFunc
	confirmOnce sync.Once
	confirmed   bool // guarded by Client.mu
	pending     int  // guarded by Client.mu
	closed      bool // guarded by Client.mu

	streamMu      sync.Mutex
	streams       map[uint64]qio.Stream
	streamsClosed bool
}

func (s *quicSession) addStream(st qio.Stream) bool {
	s.streamMu.Lock()
	defer s.streamMu.Unlock()
	if s.streamsClosed {
		return false
	}
	if s.streams == nil {
		s.streams = make(map[uint64]qio.Stream)
	}
	s.streams[st.ID()] = st
	return true
}

func (s *quicSession) removeStream(id uint64) {
	s.streamMu.Lock()
	delete(s.streams, id)
	s.streamMu.Unlock()
}

func (c *Client) closeStreams(sess *quicSession) {
	sess.streamMu.Lock()
	streams := sess.streams
	sess.streams = make(map[uint64]qio.Stream)
	sess.streamsClosed = true
	sess.streamMu.Unlock()
	for _, st := range streams {
		_ = st.Close()
	}
}

// drainAndDrop evicts this session immediately so later opens can dial a fresh
// connection, while existing streams retain the old session for a bounded drain.
func (c *Client) drainAndDrop(sess *quicSession, bound time.Duration) {
	c.mu.Lock()
	if c.quicSess == sess {
		c.quic = nil
		c.quicSess = nil
		c.router = nil
		c.cancel = nil
		c.used0 = false
	}
	c.mu.Unlock()
	timer := time.NewTimer(bound)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-c.lifeCtx.Done():
	case <-sess.conn.Context().Done():
	}
	c.closeQUICSession(sess)
}

// acquireQUIC returns a published session, or reserves and opens the cold
// session's stream 0. Cold waiters are released only after Auth+FlowRequest
// has been written by publishQUIC; they never wait for its SetupResult.
func (c *Client) acquireQUIC(ctx context.Context, kind wire.FlowKind) (*quicSession, qio.Stream, bool, error) {
	for {
		c.mu.Lock()
		if c.quic != nil {
			if kind == wire.FlowUDP && c.quic.MaxDatagramSize() <= 0 {
				c.mu.Unlock()
				return nil, nil, false, errors.New("nw3: portal does not support UDP DATAGRAMs")
			}
			select {
			case <-c.quic.Context().Done():
				sess := c.quicSess
				c.mu.Unlock()
				if sess != nil {
					c.closeQUICSession(sess)
				}
				continue
			default:
			}
			if c.quicSess == nil {
				// Preserve support for package-local users which inject an
				// already authenticated connection and router directly.
				runCtx, cancel := context.WithCancel(context.Background())
				sess := &quicSession{conn: c.quic, router: c.router, cancel: cancel, confirmed: c.used0, streams: make(map[uint64]qio.Stream)}
				if c.used0 {
					sess.confirmOnce.Do(func() {})
				}
				c.quicSess = sess
				c.cancel = cancel
				c.watchQUIC(sess, runCtx)
			}
			sess := c.quicSess
			if sess.closed {
				c.mu.Unlock()
				continue
			}
			sess.pending++
			c.mu.Unlock()
			st, err := sess.conn.OpenStream(ctx)
			if err != nil {
				c.setupDone(sess)
				return nil, nil, false, err
			}
			return sess, st, false, nil
		}
		if c.opening != nil {
			opening := c.opening
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, nil, false, ctx.Err()
			case <-opening:
				continue
			}
		}
		opening := make(chan struct{})
		c.opening = opening
		c.mu.Unlock()

		conn, err := c.cfg.DialQUIC(ctx)
		if err != nil {
			c.finishOpening(nil, opening)
			return nil, nil, false, err
		}
		if conn.ALPN() != wire.ALPN || conn.TLSVersion() != tls.VersionTLS13 {
			_ = conn.CloseWithError(0, "alpn")
			c.finishOpening(nil, opening)
			return nil, nil, false, errors.New("nw3: QUIC handshake rejected")
		}
		if kind == wire.FlowUDP && conn.MaxDatagramSize() <= 0 {
			_ = conn.CloseWithError(0, "datagrams")
			c.finishOpening(nil, opening)
			return nil, nil, false, errors.New("nw3: portal does not support UDP DATAGRAMs")
		}
		runCtx, cancel := context.WithCancel(context.Background())
		router := dgram.NewRouter(conn, c.rt.QUICUDPQueue)
		router.SetOverhead(c.cfg.DatagramOverhead)
		go router.Run(runCtx)
		sess := &quicSession{conn: conn, router: router, cancel: cancel, pending: 1, streams: make(map[uint64]qio.Stream)}
		c.mu.Lock()
		if c.opening != opening {
			c.mu.Unlock()
			cancel()
			_ = conn.CloseWithError(0, "closed")
			return nil, nil, false, context.Canceled
		}
		c.openingS = sess
		c.mu.Unlock()
		st, err := conn.OpenStream(ctx)
		if err != nil {
			c.finishOpening(sess, opening)
			cancel()
			_ = conn.CloseWithError(0, "stream")
			return nil, nil, false, err
		}
		if st.ID() != 0 {
			_ = st.Close()
			c.finishOpening(sess, opening)
			cancel()
			_ = conn.CloseWithError(0, "stream0")
			return nil, nil, false, errors.New("nw3: authentication stream was not stream 0")
		}
		c.watchQUIC(sess, runCtx)
		return sess, st, true, nil
	}
}

func (c *Client) finishOpening(sess *quicSession, opening chan struct{}) {
	c.mu.Lock()
	if c.openingS == sess && sess != nil {
		c.openingS = nil
	}
	if c.opening == opening {
		c.opening = nil
		close(opening)
	}
	c.mu.Unlock()
}

func (c *Client) publishQUIC(sess *quicSession) bool {
	c.mu.Lock()
	if sess.closed {
		c.mu.Unlock()
		return false
	}
	c.quic = sess.conn
	c.quicSess = sess
	c.router = sess.router
	c.cancel = sess.cancel
	c.used0 = true
	opening := c.opening
	c.opening = nil
	c.openingS = nil
	if opening != nil {
		close(opening)
	}
	c.mu.Unlock()
	return true
}

func (c *Client) confirmQUIC(sess *quicSession) {
	sess.confirmOnce.Do(func() {
		c.mu.Lock()
		if sess.closed {
			c.mu.Unlock()
			return
		}
		sess.confirmed = true
		c.mu.Unlock()
		if preAuth, ok := sess.conn.(qio.PreAuth); ok {
			preAuth.ReleasePreAuth()
		}
		go c.monitorQUIC(sess)
	})
}

// monitorQUIC rejects server-initiated bidirectional streams after the Portal
// has been authenticated, matching the Vector's client-only stream role.
func (c *Client) monitorQUIC(sess *quicSession) {
	st, err := sess.conn.AcceptStream(sess.conn.Context())
	if err == nil {
		_ = st.Close()
		_ = sess.conn.CloseWithError(1, "role direction violation")
	}
	c.closeQUICSession(sess)
}

func (c *Client) watchQUIC(sess *quicSession, runCtx context.Context) {
	go func() {
		select {
		case <-runCtx.Done():
		case <-sess.conn.Context().Done():
			c.closeQUICSession(sess)
		}
	}()
}

// setupDone releases one setup reference. An unconfirmed session is closed and
// evicted by its last exiting setup; confirmed sessions survive stream errors.
func (c *Client) setupDone(sess *quicSession) {
	c.mu.Lock()
	if sess.pending > 0 {
		sess.pending--
	}
	closeSession := !sess.confirmed && !sess.closed && sess.pending == 0
	if closeSession {
		sess.closed = true
		if c.quicSess == sess {
			c.quic = nil
			c.quicSess = nil
			c.router = nil
			c.cancel = nil
			c.used0 = false
		}
		if c.openingS == sess {
			c.openingS = nil
			if c.opening != nil {
				close(c.opening)
				c.opening = nil
			}
		}
	}
	c.mu.Unlock()
	if closeSession {
		if sess.cancel != nil {
			sess.cancel()
		}
		c.closeStreams(sess)
		_ = sess.conn.CloseWithError(0, "setup")
	}
}

func (c *Client) closeQUICSession(sess *quicSession) {
	c.mu.Lock()
	if sess.closed {
		c.mu.Unlock()
		return
	}
	sess.closed = true
	cached := c.quicSess == sess
	if cached {
		c.quic = nil
		c.quicSess = nil
		c.router = nil
		c.cancel = nil
		c.used0 = false
	}
	if c.openingS == sess {
		c.openingS = nil
		if c.opening != nil {
			close(c.opening)
			c.opening = nil
		}
	}
	cancel := sess.cancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	c.closeStreams(sess)
	_ = sess.conn.CloseWithError(0, "session")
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
	onClose       func()
}

func (c *streamConn) Read(p []byte) (int, error) { return c.Reader.Read(p) }
func (c *streamConn) LocalAddr() net.Addr        { return c.local }
func (c *streamConn) RemoteAddr() net.Addr       { return c.remote }
func (c *streamConn) Close() error {
	err := c.Stream.Close()
	if c.onClose != nil {
		c.onClose()
	}
	return err
}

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

type validatedPacketWriter interface {
	writeValidatedPacket([]byte) (bool, error)
}

func (c *limitedConn) WritePacket(p []byte) (bool, error) {
	if validator, ok := c.Conn.(packetValidator); ok && !validator.validPacket(p) {
		return false, nil
	}
	if err := c.up.WaitN(c.rateContext(), len(p)); err != nil {
		return false, err
	}
	if writer, ok := c.Conn.(validatedPacketWriter); ok {
		return writer.writeValidatedPacket(p)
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
			if !wire.ValidTargetPrefix(pkt) {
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
	return wire.ValidTargetPrefix(p)
}

func (c *uotConn) WritePacket(p []byte) (bool, error) {
	if !c.validPacket(p) {
		return false, nil
	}
	return c.writeValidatedPacket(p)
}

func (c *uotConn) writeValidatedPacket(p []byte) (bool, error) {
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
	sent, err := flowio.WritePacket(w, frame)
	if err == nil && sent {
		if flusher, ok := w.(interface{ Flush() error }); ok {
			err = flusher.Flush()
		}
	}
	return sent, err
}

type udpConn struct {
	*dgram.PacketConn
	st      qio.Stream
	socket  bool
	onClose func()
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
			if !wire.ValidTargetPrefix(pkt) {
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
	return wire.ValidTargetPrefix(p)
}

func (c *udpConn) WritePacket(p []byte) (bool, error) {
	if !c.validPacket(p) {
		return false, nil
	}
	return c.writeValidatedPacket(p)
}

func (c *udpConn) writeValidatedPacket(p []byte) (bool, error) {
	// The public limitedConn already validated the SOCKS prefix. Go straight
	// to the router so the common DATA path decodes once and allocates only its
	// single wire frame, with no intermediate UoT or [][]byte container.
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
	if c.onClose != nil {
		c.onClose()
	}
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
