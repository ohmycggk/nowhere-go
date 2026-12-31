package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/ohmycggk/nowhere-go/egress"
	"github.com/ohmycggk/nowhere-go/flowio"
	"github.com/ohmycggk/nowhere-go/internal/udperr"
	"github.com/ohmycggk/nowhere-go/morph"
	"github.com/ohmycggk/nowhere-go/nw2/wire"
	"github.com/ohmycggk/nowhere-go/portal"
	"github.com/ohmycggk/nowhere-go/qio"
	"github.com/ohmycggk/nowhere-go/runtime"
	"github.com/ohmycggk/nowhere-go/vector"
	nw3wire "github.com/ohmycggk/nowhere-go/wire"
)

const cliUDPBufferSize = 3 + 65535

var cliUDPBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, cliUDPBufferSize)
		return &b
	},
}

func loadNW3(cfg nw3Config) (runtime.Settings, error) {
	morphUDP := cfg.morph && cfg.kind != nw3Portal && cfg.endpoint.hasUDP() && !cfg.endpoint.hasTCP()
	if cfg.morph && cfg.kind != nw3Portal && cfg.endpoint.hasTCP() {
		if err := morph.ValidateTCPPreludeEnv(); err != nil {
			return runtime.Settings{}, err
		}
	}
	return runtime.Load(cfg.key, morphUDP)
}

func runNW3(ctx context.Context, cfg nw3Config, log *logger) error {
	if _, err := loadNW3(cfg); err != nil {
		return err
	}
	switch cfg.kind {
	case nw3Portal:
		return runNW3Portal(ctx, cfg, log)
	case nw3Vector:
		return runNW3Vector(ctx, cfg, log)
	case nw3Egress:
		return runNW3Egress(ctx, cfg, log)
	default:
		return fmt.Errorf("unknown command")
	}
}

func runNW3Portal(ctx context.Context, cfg nw3Config, log *logger) error {
	rt, err := loadNW3(cfg)
	if err != nil {
		return err
	}
	tlsCfg, err := loadServerTLSALPN(cfg.certPath, cfg.keyPath, cfg.tlsMode, nw3wire.ALPN)
	if err != nil {
		return err
	}
	if fp, err := serverCertFingerprintHex(tlsCfg); err == nil {
		log.info("TLS certificate SHA-256 fingerprint: %s", fp)
	}
	var upstream portal.Upstream
	if cfg.exit != nw3ExitEgress {
		fd := familyDialer{policy: cfg.dial}
		if cfg.exit == nw3ExitSocks {
			log.info("portal outbound socks %s", cfg.socks)
			upstream = socksUpstream{socksDialer{
				addr: cfg.socks, user: cfg.socksUser, pass: cfg.socksPass, fd: fd,
			}}
		} else {
			upstream = nw3Direct(cfg.dial, rt)
		}
	}
	srv, err := portal.New(portal.Config{
		SharedKey:        cfg.key,
		Morph:            cfg.morph,
		MorphCipher:      cfg.cipher,
		MorphGrade:       cfg.grade,
		TLS:              tlsCfg,
		Upstream:         upstream,
		Egress:           cfg.exit == nw3ExitEgress,
		UDPMode:          cfg.udp,
		UploadMbps:       cfg.rate,
		DownloadMbps:     cfg.etar,
		DatagramOverhead: nw3DatagramOverhead(cfg.morph),
	})
	if err != nil {
		return err
	}
	errCh := make(chan error, 2)
	if cfg.endpoint.hasTCP() {
		ln, _, err := listenAll("tcp", listenHosts(cfg.endpoint.host, cfg.endpoint.tcp.family), cfg.endpoint.tcp.port, log)
		if err != nil {
			return err
		}
		go func() { errCh <- srv.Serve(ctx, ln) }()
	}
	if cfg.endpoint.hasUDP() {
		qln, err := listenNW3UDP(cfg, tlsCfg, false, log)
		if err != nil {
			return err
		}
		go func() { errCh <- srv.ServeQUIC(ctx, qln) }()
	}
	return waitDone(ctx, errCh)
}

// nw3DatagramOverhead is the Morph UDP nonce. QUIC never sees it, so the
// datagram budget must leave room for it or a probed MTU overshoots by 12.
func nw3DatagramOverhead(morph bool) int {
	if morph {
		return 12
	}
	return 0
}

func runNW3Vector(ctx context.Context, cfg nw3Config, log *logger) error {
	rt, err := loadNW3(cfg)
	if err != nil {
		return err
	}
	client, err := newNW3VectorWithEmber(ctx, cfg, true)
	if err != nil {
		return err
	}
	defer client.Close()
	ln, _, err := listenSOCKS(cfg.inAddr, log)
	if err != nil {
		return err
	}
	defer ln.Close()
	errCh := make(chan error, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				errCh <- err
				return
			}
			go serveNW3SOCKS(ctx, client, conn, cfg.inUser, cfg.inPass, rt.TCPDataBuf, cfg.udp, rt.UDPIdleTimeout, log)
		}
	}()
	return waitDone(ctx, errCh)
}

func runNW3Egress(ctx context.Context, cfg nw3Config, log *logger) error {
	rt, err := loadNW3(cfg)
	if err != nil {
		return err
	}
	fd := familyDialer{policy: cfg.dial}
	tlsCfg, err := clientTLSConfigALPN(cfg.sni, cfg.pin, cfg.endpoint.host, nw3wire.ALPN)
	if err != nil {
		return err
	}
	eg := egress.Config{
		SharedKey:        cfg.key,
		Morph:            cfg.morph,
		MorphCipher:      cfg.cipher,
		MorphGrade:       cfg.grade,
		Upstream:         nw3Direct(cfg.dial, rt),
		UDPMode:          cfg.udp,
		UploadMbps:       cfg.rate,
		DownloadMbps:     cfg.etar,
		DatagramOverhead: nw3DatagramOverhead(cfg.morph),
	}
	if cfg.endpoint.hasUDP() && !cfg.endpoint.hasTCP() {
		eg.DialQUIC = func(ctx context.Context) (qio.Conn, error) {
			return dialNW3Carrier(ctx, cfg, tlsCfg, true)
		}
	} else {
		eg.PortalAddr = cfg.endpoint.tcpAddr()
		eg.TLS = tlsCfg
		eg.DialTCP = func(dialCtx context.Context, addr string) (net.Conn, error) {
			return fd.DialContext(dialCtx, "tcp", addr)
		}
	}
	return egress.Run(ctx, eg)
}

func newNW3Vector(ctx context.Context, cfg nw3Config) (*vector.Client, error) {
	return newNW3VectorWithEmber(ctx, cfg, true)
}

// newNW3VectorWithEmber controls whether the native Vector keeps a warmed TLS
// inventory. A one-shot probe must measure a cold setup, so it passes false.
// Ember applies only to TLS; the QUIC branch deliberately ignores it.
func newNW3VectorWithEmber(ctx context.Context, cfg nw3Config, ember bool) (*vector.Client, error) {
	tlsCfg, err := clientTLSConfigALPN(cfg.sni, cfg.pin, cfg.endpoint.host, nw3wire.ALPN)
	if err != nil {
		return nil, err
	}
	vc := vector.Config{
		SharedKey:        cfg.key,
		Morph:            cfg.morph,
		MorphCipher:      cfg.cipher,
		MorphGrade:       cfg.grade,
		UDPMode:          cfg.udp,
		UploadMbps:       cfg.rate,
		DownloadMbps:     cfg.etar,
		DatagramOverhead: nw3DatagramOverhead(cfg.morph),
		Ember:            ember,
	}
	if cfg.endpoint.hasUDP() && !cfg.endpoint.hasTCP() {
		vc.DialQUIC = func(dialCtx context.Context) (qio.Conn, error) {
			return dialNW3Carrier(dialCtx, cfg, tlsCfg, true)
		}
	} else {
		vc.PortalAddr = cfg.endpoint.tcpAddr()
		vc.TLS = tlsCfg
		vc.DialTCP = func(dialCtx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(dialCtx, "tcp", addr)
		}
	}
	client, err := vector.New(vc)
	if err != nil {
		return nil, err
	}
	_ = ctx
	return client, nil
}

func dialNW3Carrier(ctx context.Context, cfg nw3Config, tlsCfg *tls.Config, client bool) (qio.Conn, error) {
	pc, err := (familyDialer{policy: cfg.dial}).listenPacket(cfg.endpoint.udpAddr())
	if err != nil {
		return nil, err
	}
	if cfg.morph {
		keys, kerr := morph.DeriveWithOptions([]byte(cfg.key), cfg.cipher, cfg.grade)
		if kerr != nil {
			_ = pc.Close()
			return nil, kerr
		}
		pc, err = morph.WrapPacketConn(pc, keys, client)
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
	}
	rt, err := loadNW3(cfg)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	conn, err := dialNW3QUIC(ctx, pc, cfg.endpoint.udpAddr(), tlsCfg, rt.UDPIdleTimeout, rt.Profile, cfg.morph)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	return conn, nil
}

func listenNW3UDP(cfg nw3Config, tlsCfg *tls.Config, client bool, log *logger) (qio.Listener, error) {
	pcs, _, err := listenUDPPacket(cfg.endpoint.host, cfg.endpoint.udp.port, cfg.endpoint.udp.family, log)
	if err != nil {
		return nil, err
	}
	var listeners []qio.Listener
	for _, pc := range pcs {
		if cfg.morph {
			keys, kerr := morph.DeriveWithOptions([]byte(cfg.key), cfg.cipher, cfg.grade)
			if kerr != nil {
				return nil, kerr
			}
			pc, err = morph.WrapPacketConn(pc, keys, client)
			if err != nil {
				return nil, err
			}
		}
		rt, err := loadNW3(cfg)
		if err != nil {
			return nil, err
		}
		ln, err := listenNW3QUIC(pc, tlsCfg, rt.UDPIdleTimeout, rt.Profile, cfg.morph)
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, ln)
	}
	if len(listeners) == 1 {
		return listeners[0], nil
	}
	return &multiNW3{listeners: listeners, ch: make(chan qioAccept)}, nil
}

type qioAccept struct {
	c   qio.Conn
	err error
}

type multiNW3 struct {
	listeners []qio.Listener
	ch        chan qioAccept
	once      sync.Once
}

func (m *multiNW3) Accept(ctx context.Context) (qio.Conn, error) {
	m.once.Do(func() {
		for _, ln := range m.listeners {
			go func(ln qio.Listener) {
				for {
					c, err := ln.Accept(context.Background())
					m.ch <- qioAccept{c, err}
					if err != nil {
						return
					}
				}
			}(ln)
		}
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-m.ch:
		return res.c, res.err
	}
}

func (m *multiNW3) Close() error {
	var err error
	for _, ln := range m.listeners {
		if e := ln.Close(); e != nil {
			err = e
		}
	}
	return err
}

func nw3Direct(policy dialPolicy, rt runtime.Settings) portal.Direct {
	direct := portal.Direct{
		TCPDialTimeout: rt.TCPDialTimeout,
		UDPDialTimeout: rt.UDPDialTimeout,
	}
	switch policy.mode {
	case dialDualStack:
		direct.SourceAddr4 = policy.v4
		direct.SourceAddr6 = policy.v6
	case dialLegacy:
		if policy.legacy != nil {
			if policy.legacy.To4() != nil {
				direct.SourceAddr4 = policy.legacy
				direct.DisableIPv6 = true
			} else {
				direct.SourceAddr6 = policy.legacy
				direct.DisableIPv4 = true
			}
		}
	}
	return direct
}

type socksUpstream struct{ socksDialer }

func (s socksUpstream) DialTCP(ctx context.Context, target nw3wire.Target) (net.Conn, error) {
	return s.DialContext(ctx, "tcp", target.HostPort())
}

func (s socksUpstream) DialUDP(ctx context.Context, target nw3wire.Target) (net.Conn, error) {
	return s.DialContext(ctx, "udp", target.HostPort())
}

func (s socksUpstream) OpenUDP(ctx context.Context) (net.Conn, error) {
	control, udp, err := s.socksDialer.dialUDPAssociation(ctx)
	if err != nil {
		return nil, err
	}
	return newSocksAddressedUDPConn(control, udp), nil
}

func serveNW3SOCKS(ctx context.Context, client *vector.Client, conn net.Conn, user, pass string, tcpBufSize int, udpMode nw3wire.UDPMode, udpIdleTimeout time.Duration, log *logger) {
	defer conn.Close()
	var cmd byte
	var target wire.Target
	if err := setupWithShutdown(ctx, func() error {
		if err := socksHandshake(conn, user, pass); err != nil {
			return err
		}
		var err error
		cmd, target, err = socksReadRequest(conn)
		return err
	}); err != nil {
		return
	}
	switch cmd {
	case socksCmdConnect:
		nt, err := toNW3Target(target)
		if err != nil {
			_ = socksReply(conn, 0x04, conn.LocalAddr())
			return
		}
		remote, err := client.OpenTCP(ctx, nt)
		if err != nil {
			_ = socksReply(conn, 0x05, conn.LocalAddr())
			log.debug("open tcp %s: %v", nt.HostPort(), err)
			return
		}
		defer remote.Close()
		if err := socksReply(conn, 0x00, conn.LocalAddr()); err != nil {
			return
		}
		flowio.RelaySize(conn, remote, nil, nil, tcpBufSize)
	case socksCmdUDP:
		if err := serveNW3UDP(ctx, client, conn, target, udpMode, udpIdleTimeout, log); err != nil {
			log.debug("udp associate: %v", err)
		}
	default:
		_ = socksReply(conn, 0x07, conn.LocalAddr())
	}
}

type nw3UDPClient interface {
	OpenUDP(context.Context) (net.Conn, error)
	OpenUDPTarget(context.Context, nw3wire.Target) (net.Conn, error)
}

var (
	_ portal.Upstream     = socksUpstream{}
	_ portal.Upstream     = portal.Direct{}
	_ nw3UDPClient        = (*vector.Client)(nil)
	_ flowio.PacketWriter = (*socksAddressedUDPConn)(nil)
)

type nw3UDPFlow struct {
	conn   net.Conn
	idle   time.Duration
	onIdle func()

	mu     sync.Mutex
	timer  *time.Timer
	stop   chan struct{}
	last   time.Time
	closed bool
}

func newNW3UDPFlow(conn net.Conn, idle time.Duration, onIdle func(*nw3UDPFlow)) *nw3UDPFlow {
	f := &nw3UDPFlow{conn: conn, idle: idle, stop: make(chan struct{}), last: time.Now()}
	if onIdle != nil {
		f.onIdle = func() { onIdle(f) }
	}
	if idle > 0 {
		f.timer = time.NewTimer(idle)
		go f.watchIdle()
	}
	return f
}

func (f *nw3UDPFlow) watchIdle() {
	for {
		select {
		case <-f.timer.C:
		case <-f.stop:
			return
		}
		f.mu.Lock()
		if f.closed {
			f.mu.Unlock()
			return
		}
		remaining := f.idle - time.Since(f.last)
		if remaining > 0 {
			f.timer.Reset(remaining)
			f.mu.Unlock()
			continue
		}
		f.closed = true
		f.timer.Stop()
		f.mu.Unlock()
		_ = f.conn.Close()
		if f.onIdle != nil {
			f.onIdle()
		}
		return
	}
}

func (f *nw3UDPFlow) touch() {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.last = time.Now()
	if f.timer != nil {
		f.timer.Reset(f.idle)
	}
	f.mu.Unlock()
}

func (f *nw3UDPFlow) isClosed() bool {
	f.mu.Lock()
	closed := f.closed
	f.mu.Unlock()
	return closed
}

func writeNW3UDPPacket(flow *nw3UDPFlow, p []byte) error {
	sent, err := flowio.WritePacket(flow.conn, p)
	if err != nil {
		return err
	}
	if sent {
		flow.touch()
	}
	// false,nil is a consumed drop: keep the Flow and its idle deadline
	// unchanged, and let the next datagram try again.
	return nil
}

func (f *nw3UDPFlow) close() {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	if f.timer != nil {
		f.timer.Stop()
	}
	close(f.stop)
	f.mu.Unlock()
	_ = f.conn.Close()
}

func serveNW3UDP(ctx context.Context, client nw3UDPClient, control net.Conn, requested wire.Target, mode nw3wire.UDPMode, idleTimeout time.Duration, log *logger) error {
	if !mode.Valid() {
		return fmt.Errorf("udp must be socket or target")
	}
	peerHost, _, err := net.SplitHostPort(control.RemoteAddr().String())
	if err != nil {
		_ = socksReply(control, 0x01, nil)
		return err
	}
	peerIP := net.ParseIP(peerHost)
	peerAddr, peerOK := netip.AddrFromSlice(peerIP)
	// A UDP ASSOCIATE request address is a source constraint, not a dial
	// target: the unspecified address means "any source", a matching IP with a
	// nonzero port pins the client source port. Domains are not constraints.
	if requested.Type == wire.TargetTypeDomain {
		_ = socksReply(control, 0x02, nil)
		return fmt.Errorf("domain udp source constraint unsupported")
	}
	if !peerOK || (!requested.Addr.Unmap().IsUnspecified() && requested.Addr.Unmap() != peerAddr.Unmap()) {
		_ = socksReply(control, 0x02, nil)
		return fmt.Errorf("udp source ip differs from control peer")
	}
	udp, err := net.ListenPacket("udp", bindUDPFor(control))
	if err != nil {
		_ = socksReply(control, 0x01, nil)
		return err
	}
	var closeUDPOnce sync.Once
	closeUDP := func() { closeUDPOnce.Do(func() { _ = udp.Close() }) }
	defer closeUDP()
	if err := socksReply(control, 0x00, udp.LocalAddr()); err != nil {
		return err
	}

	// The association context is independent of any one Flow. Ending or idling
	// a Flow must not close the SOCKS control association, while control EOF,
	// unexpected control data, or parent cancellation must unblock OpenUDP and
	// close every active Flow so blocked uploads and readers can finish.
	assocCtx, cancelAssoc := context.WithCancel(ctx)
	type destKey struct {
		host string
		port uint16
	}
	var mu sync.Mutex
	flows := map[destKey]*nw3UDPFlow{}
	shuttingDown := false
	var readers sync.WaitGroup
	closeAll := func() {
		cancelAssoc()
		closeUDP()
		mu.Lock()
		shuttingDown = true
		active := make([]*nw3UDPFlow, 0, len(flows))
		for key, flow := range flows {
			active = append(active, flow)
			delete(flows, key)
		}
		mu.Unlock()
		for _, flow := range active {
			flow.close()
		}
	}
	retire := func(key destKey, flow *nw3UDPFlow) {
		mu.Lock()
		if flows[key] == flow {
			delete(flows, key)
		}
		mu.Unlock()
		flow.close()
	}
	startReader := func(key destKey, flow *nw3UDPFlow, src net.Addr, target wire.Target) {
		readers.Add(1)
		go func() {
			defer readers.Done()
			defer retire(key, flow)
			rbp := cliUDPBufPool.Get().(*[]byte)
			defer cliUDPBufPool.Put(rbp)
			rbuf := *rbp
			for {
				n, err := flow.conn.Read(rbuf)
				if err == nil {
					if mode == nw3wire.UDPSocket && n == 0 {
						continue
					}
					var pkt []byte
					if mode == nw3wire.UDPSocket {
						// The addressed Flow already carries the actual source
						// Address||Payload. Preserve it byte-for-byte, including
						// Domain sources, and add only the SOCKS UDP prefix.
						pkt = make([]byte, 3+n)
						copy(pkt[3:], rbuf[:n])
					} else {
						pkt, err = encodeSocksUDP(target, rbuf[:n])
						if err != nil {
							continue
						}
					}
					if _, writeErr := udp.WriteTo(pkt, src); writeErr == nil {
						flow.touch()
					}
				}
				if err != nil {
					return
				}
			}
		}()
	}
	openFlow := func(key destKey, nt nw3wire.Target) (*nw3UDPFlow, error) {
		var conn net.Conn
		var err error
		if mode == nw3wire.UDPSocket {
			conn, err = client.OpenUDP(assocCtx)
		} else {
			conn, err = client.OpenUDPTarget(assocCtx, nt)
		}
		if err != nil {
			return nil, err
		}
		if conn == nil {
			return nil, fmt.Errorf("nw3 udp open returned a nil connection")
		}
		flow := newNW3UDPFlow(conn, idleTimeout, func(f *nw3UDPFlow) { retire(key, f) })
		mu.Lock()
		if shuttingDown {
			mu.Unlock()
			flow.close()
			return nil, net.ErrClosed
		}
		if old := flows[key]; old != nil {
			mu.Unlock()
			flow.close()
			return nil, fmt.Errorf("nw3 udp flow already exists")
		}
		flows[key] = flow
		mu.Unlock()
		return flow, nil
	}

	controlDone := make(chan struct{})
	var controlErr error
	stopCtx := context.AfterFunc(ctx, func() {
		_ = control.SetReadDeadline(time.Now())
		closeAll()
	})
	go func() {
		var b [1]byte
		n, err := control.Read(b[:])
		if ctxErr := ctx.Err(); ctxErr != nil {
			controlErr = ctxErr
		} else {
			switch {
			case n > 0:
				controlErr = fmt.Errorf("unexpected socks udp control data")
			case err == io.EOF:
				controlErr = nil
			case err != nil:
				controlErr = err
			default:
				controlErr = io.ErrUnexpectedEOF
			}
		}
		cancelAssoc()
		close(controlDone)
		closeAll()
	}()
	defer func() {
		stopCtx()
		cancelAssoc()
		_ = control.SetReadDeadline(time.Now())
		closeAll()
		<-controlDone
		readers.Wait()
	}()

	// expected pins the accepted client source: the request port when given,
	// otherwise the first fully valid datagram source. Invalid datagrams never
	// pin a source and never open a Flow.
	var expected *net.UDPAddr
	if requested.Port != 0 {
		expected = &net.UDPAddr{IP: peerIP, Port: int(requested.Port)}
	}
	bp := cliUDPBufPool.Get().(*[]byte)
	defer cliUDPBufPool.Put(bp)
	buf := *bp
	for {
		n, src, err := udp.ReadFrom(buf)
		if err != nil {
			if udperr.IsTransient(err) {
				continue
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-controlDone:
				return controlErr
			default:
				return err
			}
		}
		from, ok := src.(*net.UDPAddr)
		if !ok || !from.IP.Equal(peerIP) {
			continue
		}
		if expected != nil && (expected.Port != from.Port || !expected.IP.Equal(from.IP)) {
			continue
		}
		target, payload, err := decodeSocksUDP(buf[:n])
		if err != nil {
			continue
		}
		nt, err := toNW3Target(target)
		if err != nil {
			continue
		}
		if expected == nil {
			expected = from
		}
		key := destKey{}
		if mode == nw3wire.UDPTarget {
			key = destKey{host: targetHost(target), port: target.Port}
		}
		body := payload
		if mode == nw3wire.UDPSocket {
			body = buf[3:n]
		}
		// Write one validated datagram. If an upstream Flow ended between the
		// lookup and Write, retire it and retry once so the next valid packet
		// rebuilds instead of being lost.
		for attempt := 0; attempt < 2; attempt++ {
			mu.Lock()
			flow := flows[key]
			mu.Unlock()
			if flow == nil || flow.isClosed() {
				if flow != nil {
					retire(key, flow)
				}
				flow, err = openFlow(key, nt)
				if err != nil {
					select {
					case <-controlDone:
						return controlErr
					case <-ctx.Done():
						return ctx.Err()
					default:
					}
					log.debug("open udp %s: %v", nt.HostPort(), err)
					break
				}
				startReader(key, flow, from, target)
			}
			writeErr := writeNW3UDPPacket(flow, body)
			if writeErr == nil {
				break
			}
			retire(key, flow)
			select {
			case <-controlDone:
				return controlErr
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
		}
	}
}

func toNW3Target(t wire.Target) (nw3wire.Target, error) {
	if t.Type == wire.TargetTypeDomain {
		return nw3wire.NewDomainTarget(t.Host, t.Port)
	}
	return nw3wire.NewIPTarget(t.Addr, t.Port)
}

// loadServerTLSALPN builds a portal certificate with a single ALPN.
func loadServerTLSALPN(certPath, keyPath string, mode int, alpn string) (*tls.Config, error) {
	cfg, err := loadServerTLS(appConfig{tlsMode: mode, certPath: certPath, keyPath: keyPath})
	if err != nil {
		return nil, err
	}
	cfg.NextProtos = []string{alpn}
	return cfg, nil
}

func clientTLSConfigALPN(sni, pin, host, alpn string) (*tls.Config, error) {
	cfg, err := clientTLSConfig(sni, pin, host)
	if err != nil {
		return nil, err
	}
	cfg.NextProtos = []string{alpn}
	return cfg, nil
}

// Keep io import used when relay paths type-check in editors that drop it.
var _ = io.EOF
