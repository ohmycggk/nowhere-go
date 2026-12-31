// Package egress is the Nowhere 3 exit client. It dials Portal over one
// carrier, registers, and only then dials targets for Portal-opened flows.
// TLS keeps a standby pool. QUIC keeps one connection and accepts many flows.
package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ohmycggk/nowhere-go/dgram"
	"github.com/ohmycggk/nowhere-go/flowio"
	"github.com/ohmycggk/nowhere-go/internal/bufpool"
	"github.com/ohmycggk/nowhere-go/morph"
	"github.com/ohmycggk/nowhere-go/qio"
	"github.com/ohmycggk/nowhere-go/runtime"
	"github.com/ohmycggk/nowhere-go/wire"
)

const keepalive = 15 * time.Second

// Config is one Egress process. Set DialQUIC or DialTCP, not both.
type Config struct {
	SharedKey   string
	Morph       bool
	MorphCipher morph.Cipher
	MorphGrade  morph.Grade
	PortalAddr  string
	TLS         *tls.Config
	DialTCP     func(ctx context.Context, addr string) (net.Conn, error)
	DialQUIC    func(ctx context.Context) (qio.Conn, error)
	Upstream    interface {
		DialTCP(ctx context.Context, target wire.Target) (net.Conn, error)
		DialUDP(ctx context.Context, target wire.Target) (net.Conn, error)
		OpenUDP(ctx context.Context) (net.Conn, error)
	}
	UploadMbps   int
	DownloadMbps int
	// UDPMode selects addressed UDP socket packets or legacy bare-payload
	// target associations. The zero value is UDPSocket.
	UDPMode wire.UDPMode
	// DatagramOverhead is subtracted from the QUIC datagram size. Morph UDP
	// uses 12 for the unmasked nonce so the prefix counts toward the path MTU.
	DatagramOverhead int
}

// ErrBusy is returned when a single registration finds the Portal at its
// pending TLS cap. The TLS supervisor treats it as a full pool, not a failure.
var ErrBusy = errors.New("nw3: egress registration busy")

var errQUICDrained = errors.New("nw3: QUIC connection drained")

type quicDrainContextKey struct{}

// quicDrainState closes admission and the drain notification atomically. The
// accept loop adds a flow to its WaitGroup under the same mutex, so a flow is
// either fully admitted before exhaustion or rejected after it.
type quicDrainState struct {
	mu       sync.Mutex
	draining bool
	done     chan struct{}
	once     sync.Once
}

func newQUICDrainState() *quicDrainState {
	return &quicDrainState{done: make(chan struct{})}
}

func (d *quicDrainState) begin() {
	d.mu.Lock()
	if !d.draining {
		d.draining = true
		d.once.Do(func() { close(d.done) })
	}
	d.mu.Unlock()
}

// Run registers with Portal and serves flows until ctx ends.
func Run(ctx context.Context, cfg Config) error {
	if err := wire.ValidateServiceKey(cfg.SharedKey); err != nil {
		return err
	}
	if !cfg.MorphCipher.Valid() {
		return errors.New("cipher must be chacha or aes")
	}
	if !cfg.MorphGrade.Valid() {
		return errors.New("grade must be full or core")
	}
	if !cfg.UDPMode.Valid() {
		return errors.New("udp must be socket or target")
	}
	if cfg.Upstream == nil {
		return errors.New("nw3: egress requires an upstream")
	}
	if (cfg.DialQUIC == nil) == (cfg.DialTCP == nil) {
		return errors.New("nw3: egress requires exactly one carrier")
	}
	rt, err := runtime.Load(cfg.SharedKey, cfg.Morph && cfg.DialQUIC != nil)
	if err != nil {
		return err
	}
	creds, err := wire.NewCredentials(cfg.SharedKey)
	if err != nil {
		return err
	}
	if cfg.DialTCP != nil {
		if cfg.TLS == nil {
			return errors.New("nw3: egress TLS carrier requires a TLS config")
		}
		var keys *morph.Keys
		if cfg.Morph {
			if err := morph.ValidateTCPPreludeEnv(); err != nil {
				return err
			}
			k, err := morph.DeriveWithOptions([]byte(cfg.SharedKey), cfg.MorphCipher, cfg.MorphGrade)
			if err != nil {
				return err
			}
			keys = &k
		}
		tlsCfg := cfg.TLS.Clone()
		tlsCfg.MinVersion = tls.VersionTLS13
		tlsCfg.MaxVersion = tls.VersionTLS13
		tlsCfg.NextProtos = []string{wire.ALPN}
		cfg.TLS = tlsCfg
		return runTLS(ctx, cfg, creds, rt, keys)
	}
	return runQUIC(ctx, cfg, creds, rt)
}

type session struct {
	cfg   Config
	creds *wire.Credentials
	keys  *morph.Keys
	rt    runtime.Settings
	up    *flowio.Limiter
	down  *flowio.Limiter
	// draining stops new UDP route allocation after ID exhaustion without
	// disturbing flows that are already established on this connection.
	draining atomic.Bool
}

func newSession(cfg Config, creds *wire.Credentials, rt runtime.Settings) *session {
	return &session{
		cfg: cfg, creds: creds, rt: rt,
		up: flowio.NewMbps(cfg.UploadMbps), down: flowio.NewMbps(cfg.DownloadMbps),
	}
}

// runTLS is the Hydra supervisor. The budget counts connections being
// established, registering, or waiting. Active flows do not count. It starts
// with one seed and adds up to two replacements when a standby connection
// receives FlowStart. Failures do not grow the pool. At zero it restores one
// seed after the service cooldown.
func runTLS(ctx context.Context, cfg Config, creds *wire.Credentials, rt runtime.Settings, keys *morph.Keys) error {
	s := newSession(cfg, creds, rt)
	s.keys = keys
	var mu sync.Mutex
	budget := 0
	wake := make(chan struct{}, 1)
	signal := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	var wg sync.WaitGroup
	var launch func(n int)
	launch = func(n int) {
		mu.Lock()
		var starts int
		for ; n > 0 && budget < rt.EgressTLSPoolMax; n-- {
			budget++
			starts++
		}
		mu.Unlock()
		for i := 0; i < starts; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				replace := s.tlsOnce(ctx)
				mu.Lock()
				budget--
				mu.Unlock()
				if replace > 0 {
					launch(replace)
				}
				signal()
			}()
		}
	}
	launch(1)
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		case <-wake:
		}
		mu.Lock()
		empty := budget == 0
		mu.Unlock()
		if !empty {
			continue
		}
		timer := time.NewTimer(rt.ServiceCooldown)
		select {
		case <-ctx.Done():
			timer.Stop()
			wg.Wait()
			return ctx.Err()
		case <-timer.C:
			launch(1)
		}
	}
}

// tlsOnce dials, registers, and serves one flow. It returns how many
// replacement connections the supervisor should start: two after FlowStart,
// zero after failure, disconnect, expiry, or BUSY.
func (s *session) tlsOnce(ctx context.Context) int {
	if ctx.Err() != nil {
		return 0
	}
	setupCtx, cancel := context.WithTimeout(ctx, s.rt.HandshakeTimeout)
	defer cancel()
	type dialResult struct {
		conn net.Conn
		err  error
	}
	var dialMu sync.Mutex
	var dialAbandoned bool
	dialed := make(chan dialResult, 1)
	go func() {
		conn, err := s.cfg.DialTCP(setupCtx, s.cfg.PortalAddr)
		dialMu.Lock()
		if dialAbandoned {
			dialMu.Unlock()
			if conn != nil {
				_ = conn.Close()
			}
			return
		}
		dialed <- dialResult{conn, err}
		dialMu.Unlock()
	}()
	var raw net.Conn
	select {
	case <-setupCtx.Done():
		cancel()
		dialMu.Lock()
		dialAbandoned = true
		select {
		case got := <-dialed:
			dialMu.Unlock()
			if got.conn != nil {
				_ = got.conn.Close()
			}
		default:
			dialMu.Unlock()
		}
		s.cool(ctx)
		return 0
	case got := <-dialed:
		if got.err != nil {
			cancel()
			if got.conn != nil {
				_ = got.conn.Close()
			}
			s.cool(ctx)
			return 0
		}
		raw = got.conn
	}
	// A registered TLS standby can wait for FlowStart until TLSStandbyTTL,
	// which is much longer than service shutdown. Cancellation must close the
	// underlying socket so both standby reads and active relays unblock;
	// otherwise runTLS cannot drain its WaitGroup on Egress.Close.
	rawConn := raw
	stopClose := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	defer stopClose()
	enableKeepalive(raw)
	if s.keys != nil {
		wrapped, wrapErr := morph.WrapTCPClient(raw, *s.keys)
		if wrapErr != nil {
			_ = raw.Close()
			s.cool(ctx)
			return 0
		}
		raw = wrapped
	}
	tlsConn := tls.Client(raw, s.cfg.TLS)
	err := tlsConn.HandshakeContext(setupCtx)
	if err != nil {
		_ = tlsConn.Close()
		s.cool(ctx)
		return 0
	}
	state := tlsConn.ConnectionState()
	exp, err := exportTLS(state)
	if err != nil || state.NegotiatedProtocol != wire.ALPN || state.Version != tls.VersionTLS13 {
		_ = tlsConn.Close()
		s.cool(ctx)
		return 0
	}
	clearDeadline := armContextDeadline(setupCtx, tlsConn)
	defer clearDeadline()
	if err := wire.WriteAuthFrame(tlsConn, s.creds, wire.RoleEgress, wire.AuthTLS, exp); err != nil {
		_ = tlsConn.Close()
		return 0
	}
	res, err := wire.ReadRegistrationResult(tlsConn)
	if err != nil || res == wire.RegistrationBusy {
		_ = tlsConn.Close()
		return 0
	}
	clearDeadline()
	cancel()
	// The standby TTL starts only after ACCEPTED. The first read is FlowStart;
	// its arrival, or the deadline, ends standby. A deadline is expiry and
	// does not grow the pool.
	br := bufio.NewReader(tlsConn)
	_ = tlsConn.SetReadDeadline(time.Now().Add(runtime.TLSStandbyTTL))
	kind, target, ok, err := wire.ReadFlowRequestWithMode(br, s.cfg.UDPMode)
	_ = tlsConn.SetReadDeadline(time.Time{})
	if err != nil || !ok {
		if err != nil && ctx.Err() == nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			_ = tlsConn.SetWriteDeadline(time.Now().Add(time.Second))
			if err := wire.WriteSetupResult(tlsConn, wire.SetupInvalidRequest); err != nil {
				// tls.Close would replace this deadline and send close_notify with
				// the next output sequence, even though this record was not sent.
				_ = tlsConn.NetConn().Close()
				return 0
			}
		}
		_ = tlsConn.Close()
		return 0
	}
	defer tlsConn.Close()
	s.serveOne(ctx, &pipe{Reader: br, write: tlsConn, closer: tlsConn}, nil, kind, target, 1, true)
	return 2
}

func (s *session) cool(ctx context.Context) {
	timer := time.NewTimer(s.rt.ServiceCooldown)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func runQUIC(ctx context.Context, cfg Config, creds *wire.Credentials, rt runtime.Settings) error {
	s := newSession(cfg, creds, rt)
	for {
		if err := s.quicOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			s.cool(ctx)
			continue
		}
		return nil
	}
}

func (s *session) quicOnce(ctx context.Context) error {
	s.draining.Store(false)
	conn, err := s.cfg.DialQUIC(ctx)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	if conn.ALPN() != wire.ALPN || conn.TLSVersion() != tls.VersionTLS13 {
		return errors.New("nw3: QUIC handshake rejected")
	}
	regCtx, cancel := context.WithTimeout(ctx, s.rt.HandshakeTimeout)
	defer cancel()
	st, err := conn.OpenStream(regCtx)
	if err != nil {
		return err
	}
	if st.ID() != 0 {
		return errors.New("nw3: authentication stream was not stream 0")
	}
	clearDeadline := armContextDeadline(regCtx, st)
	defer clearDeadline()
	exp, err := exporter(conn)
	if err != nil {
		return err
	}
	if err := wire.WriteAuthFrame(st, s.creds, wire.RoleEgress, wire.AuthQUIC, exp); err != nil {
		return err
	}
	if err := st.CloseWrite(); err != nil {
		return err
	}
	res, err := wire.ReadRegistrationResult(st)
	clearDeadline()
	cancel()
	_ = st.Close()
	st = nil
	if err != nil {
		return err
	}
	if res == wire.RegistrationBusy {
		return ErrBusy
	}
	if res != wire.RegistrationAccepted {
		return errors.New("nw3: invalid registration result")
	}
	clearDeadline()
	router := dgram.NewRouter(conn, s.rt.QUICUDPQueue)
	router.SetOverhead(s.cfg.DatagramOverhead)
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	go router.Run(runCtx)
	drain := newQUICDrainState()
	flowCtx := context.WithValue(ctx, quicDrainContextKey{}, drain)
	acceptCtx, cancelAccept := context.WithCancel(ctx)
	defer cancelAccept()
	type acceptResult struct {
		stream qio.Stream
		err    error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		stream, err := conn.AcceptStream(acceptCtx)
		accepted <- acceptResult{stream: stream, err: err}
	}()
	var flows sync.WaitGroup
	waitFlows := func() {
		done := make(chan struct{})
		go func() {
			flows.Wait()
			close(done)
		}()
		timer := time.NewTimer(s.rt.ShutdownTimeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			// The drain window expired. Closing the connection releases
			// registered streams and their relay monitors.
			_ = conn.CloseWithError(0, "drain timeout")
		}
	}
	for {
		select {
		case <-drain.done:
			cancelAccept()
			waitFlows()
			return errQUICDrained
		case <-ctx.Done():
			cancelAccept()
			_ = conn.CloseWithError(0, "")
			return ctx.Err()
		case result := <-accepted:
			if result.err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return result.err
			}
			flow := result.stream
			if flow.ID()&2 != 0 || flow.ID()&1 == 0 {
				_ = flow.Close()
				_ = conn.CloseWithError(0, "direction")
				return errors.New("nw3: invalid business stream direction")
			}
			// Match the reference accept loop: ID exhaustion retires the
			// connection before another business flow is started.
			if _, err := wire.UDPFlowID(flow.ID(), true); err != nil {
				_ = flow.Close()
				s.beginDrain(flowCtx)
				continue
			}
			drain.mu.Lock()
			if drain.draining {
				drain.mu.Unlock()
				_ = flow.Close()
				continue
			}
			flows.Add(1)
			drain.mu.Unlock()
			go func() {
				defer flows.Done()
				s.serveStream(flowCtx, router, flow, true, conn.Context())
			}()
			go func() {
				stream, err := conn.AcceptStream(acceptCtx)
				accepted <- acceptResult{stream: stream, err: err}
			}()
		}
	}
}

func (s *session) beginDrain(ctx context.Context) {
	s.draining.Store(true)
	if drain, ok := ctx.Value(quicDrainContextKey{}).(*quicDrainState); ok {
		drain.begin()
	}
}

func (s *session) serveStream(ctx context.Context, router *dgram.Router, st qio.Stream, server bool, connCtx ...context.Context) {
	defer st.Close()
	_ = st.SetReadDeadline(time.Now().Add(s.rt.FlowSetupTimeout))
	br := bufio.NewReader(st)
	kind, target, ok, err := wire.ReadFlowRequestWithMode(br, s.cfg.UDPMode)
	_ = st.SetReadDeadline(time.Time{})
	if !ok && err == nil {
		// A clean EOF before FlowStart is an idle close, not a bad request.
		return
	}
	if err != nil || !ok {
		_ = wire.WriteSetupResult(st, wire.SetupInvalidRequest)
		return
	}
	client := &pipe{Reader: br, write: st, closer: st}
	if len(connCtx) != 0 {
		client.connCtx = connCtx[0]
	}
	s.serveOne(ctx, client, router, kind, target, st.ID(), server)
}

func (s *session) serveOne(ctx context.Context, client *pipe, router *dgram.Router, kind wire.FlowKind, target wire.Target, streamID uint64, server bool) {
	defer client.Close()
	// A UDP flow over this QUIC carrier needs DATAGRAM support. Reject it
	// before the target dial and before READY; Core forbids a fallback.
	if kind == wire.FlowUDP && router != nil && router.MaxDatagramSize() <= 0 {
		_ = wire.WriteSetupResult(client, wire.SetupInternalError)
		return
	}
	dialTimeout := s.rt.UDPDialTimeout
	if kind == wire.FlowTCP {
		dialTimeout = s.rt.TCPDialTimeout
	}
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	var peer net.Conn
	var err error
	if kind == wire.FlowTCP {
		peer, err = s.cfg.Upstream.DialTCP(dialCtx, target)
	} else if s.cfg.UDPMode == wire.UDPSocket {
		peer, err = s.cfg.Upstream.OpenUDP(dialCtx)
	} else {
		peer, err = s.cfg.Upstream.DialUDP(dialCtx, target)
	}
	cancel()
	if err != nil {
		_ = wire.WriteSetupResult(client, wire.SetupDialFailed)
		return
	}
	defer peer.Close()
	var id uint32
	var flow *dgram.Flow
	if kind == wire.FlowUDP && router != nil {
		id, err = wire.UDPFlowID(streamID, server)
		if err != nil {
			s.beginDrain(ctx)
			_ = wire.WriteSetupResult(client, wire.SetupFlowLimit)
			return
		}
		// The route must exist before READY: the peer may send a datagram as
		// soon as it observes READY on the reliable control stream.
		flow = router.Register(id)
	}
	if err := wire.WriteSetupResult(client, wire.SetupReady); err != nil {
		if flow != nil {
			router.Unregister(id)
		}
		return
	}
	if kind == wire.FlowTCP {
		relayTCP(client, peer, s.up, s.down, s.rt.TCPDataBuf)
		return
	}
	if router == nil {
		relayUoT(client, peer, s.up, s.down, s.rt.UDPIdleTimeout)
		return
	}
	relayQUIC(router, flow, client, peer, s.up, s.down, s.rt.UDPIdleTimeout)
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

// armContextDeadline bounds registration I/O by ctx and makes cancellation
// interrupt an in-flight read or write immediately.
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

func exporter(conn qio.Conn) (wire.Exporter, error) {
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

func enableKeepalive(conn net.Conn) {
	type keep interface {
		SetKeepAlive(bool) error
		SetKeepAlivePeriod(time.Duration) error
	}
	if k, ok := conn.(keep); ok {
		_ = k.SetKeepAlive(true)
		_ = k.SetKeepAlivePeriod(keepalive)
	}
}

type pipe struct {
	io.Reader
	write   io.Writer
	closer  io.Closer
	connCtx context.Context
}

func (p *pipe) Read(b []byte) (int, error)  { return p.Reader.Read(b) }
func (p *pipe) Write(b []byte) (int, error) { return p.write.Write(b) }
func (p *pipe) Close() error {
	if p.closer != nil {
		return p.closer.Close()
	}
	return nil
}
func (p *pipe) CloseWrite() error {
	if cw, ok := p.write.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return p.Close()
}

// relayTCP releases both copies immediately if the underlying QUIC carrier
// ends, including adapters whose blocked stream Read does not yet return.
func relayTCP(client *pipe, peer io.ReadWriteCloser, up, down *flowio.Limiter, bufSize int) {
	monitor := func(ctx context.Context) func() {
		if ctx == nil || ctx.Done() == nil {
			return func() {}
		}
		stop := context.AfterFunc(ctx, func() {
			_ = client.Close()
			_ = peer.Close()
		})
		return func() { stop() }
	}
	stopClient := monitor(client.connCtx)
	defer stopClient()
	var peerCtx context.Context
	if p, ok := peer.(*pipe); ok {
		peerCtx = p.connCtx
	}
	stopPeer := monitor(peerCtx)
	defer stopPeer()
	flowio.RelaySize(client, peer, up, down, bufSize)
}

func writeUoT(w io.Writer, payload []byte) error {
	if err := wire.WriteUoT(w, payload); err != nil {
		return err
	}
	if flusher, ok := w.(interface{ Flush() error }); ok {
		return flusher.Flush()
	}
	return nil
}

// udpIdle is a shared bidirectional inactivity timer. Only successful packet
// forwarding calls touch; receiving a packet that is subsequently dropped does
// not keep an otherwise idle flow alive.
type udpIdle struct {
	last       atomic.Int64
	activity   chan struct{}
	stop       chan struct{}
	done       chan struct{}
	exited     chan struct{}
	stopOnce   sync.Once
	expireOnce sync.Once
}

func newUDPIdle(timeout time.Duration, expire func()) *udpIdle {
	if timeout <= 0 {
		return nil
	}
	u := &udpIdle{
		activity: make(chan struct{}, 1),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
		exited:   make(chan struct{}),
	}
	u.last.Store(time.Now().UnixNano())
	go func() {
		defer close(u.exited)
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		for {
			select {
			case <-u.stop:
				return
			case <-u.activity:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(timeout)
			case <-timer.C:
				left := timeout - time.Since(time.Unix(0, u.last.Load()))
				if left > 0 {
					timer.Reset(left)
					continue
				}
				u.expireOnce.Do(func() {
					close(u.done)
					if expire != nil {
						expire()
					}
				})
				return
			}
		}
	}()
	return u
}

func (u *udpIdle) touch() {
	if u == nil {
		return
	}
	u.last.Store(time.Now().UnixNano())
	select {
	case u.activity <- struct{}{}:
	default:
	}
}

func (u *udpIdle) close() {
	if u == nil {
		return
	}
	u.stopOnce.Do(func() { close(u.stop) })
	<-u.exited
}

func relayUoT(client *pipe, udp net.Conn, up, down *flowio.Limiter, idle time.Duration) {
	watch := newUDPIdle(idle, func() {
		_ = udp.Close()
		_ = client.Close()
	})
	defer watch.close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		bp := bufpool.GetUDP()
		defer bufpool.PutUDP(bp)
		for {
			pkt, err := wire.ReadUoTInto(client, *bp)
			if err != nil {
				break
			}
			_ = up.WaitN(context.Background(), len(pkt))
			sent, err := flowio.WritePacket(udp, pkt)
			if err != nil {
				break
			}
			if sent {
				watch.touch()
			}
		}
		_ = udp.Close()
	}()
	go func() {
		defer wg.Done()
		bp := bufpool.GetUDP()
		defer bufpool.PutUDP(bp)
		buf := *bp
		for {
			n, err := udp.Read(buf)
			if err != nil {
				break
			}
			_ = down.WaitN(context.Background(), n)
			if err := writeUoT(client, buf[:n]); err != nil {
				break
			}
			watch.touch()
		}
		_ = client.Close()
	}()
	wg.Wait()
}

func relayQUIC(router *dgram.Router, flow *dgram.Flow, client *pipe, udp net.Conn, up, down *flowio.Limiter, idle time.Duration) {
	id := flow.ID
	defer router.CloseFlow(id)
	done := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(done) }) }
	watch := newUDPIdle(idle, func() {
		finish()
		_ = udp.Close()
		_ = client.Close()
	})
	defer watch.close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var b [1]byte
		_, _ = client.Read(b[:])
		finish()
	}()
	go func() {
		defer wg.Done()
		bp := bufpool.GetUDP()
		defer bufpool.PutUDP(bp)
		buf := *bp
		for {
			n, err := udp.Read(buf)
			if err != nil {
				finish()
				return
			}
			_ = down.WaitN(context.Background(), n)
			if err := router.Send(id, buf[:n]); err != nil {
				if errors.Is(err, wire.ErrDatagramTooLarge) || errors.Is(err, wire.ErrFragmentLimit) {
					continue
				}
				finish()
				return
			}
			watch.touch()
		}
	}()
	defer func() {
		_ = udp.Close()
		_ = client.Close()
		wg.Wait()
	}()
	for {
		select {
		case <-done:
			return
		case <-flow.Done():
			return
		case pkt, ok := <-flow.C:
			if !ok {
				return
			}
			_ = up.WaitN(context.Background(), len(pkt))
			sent, err := flowio.WritePacket(udp, pkt)
			if err != nil {
				return
			}
			if sent {
				watch.touch()
			}
		}
	}
}
