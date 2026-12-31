// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

package vector

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/morph"
	"github.com/ohmycggk/nowhere-go/runtime"
	"github.com/ohmycggk/nowhere-go/wire"
)

const emberTestLimit = 3 * time.Second

func TestEmberConstants(t *testing.T) {
	if EmberTarget != 8 || EmberCreditTau != time.Second || EmberCloseTimeout != time.Second ||
		EmberBackoffMin != 3*time.Second || EmberBackoffMax != 30*time.Second || EmberMaxTTL != 27*time.Second ||
		EmberTTLMarginFloor != 500*time.Millisecond {
		t.Fatal("public Ember constants differ from the reference contract")
	}
}

func TestEmberCreditDecayAndSaturation(t *testing.T) {
	e := newEmber(runtime.Settings{}, nil)
	defer e.close(time.Now())
	if got := e.updateCredit(0); got != 1 {
		t.Fatalf("first target = %d", got)
	}
	if got := e.updateCredit(0); got != 2 {
		t.Fatalf("second target = %d", got)
	}
	if got := e.updateCredit(EmberCreditTau); got != 1 {
		t.Fatalf("one-tau target = %d", got)
	}
	if want := 1 + 2/math.E; math.Abs(e.state.credit-want) > 1e-12 {
		t.Fatalf("credit = %.15f, want %.15f", e.state.credit, want)
	}
	for i := 0; i < 20; i++ {
		e.updateCredit(0)
	}
	if e.state.credit != EmberTarget {
		t.Fatalf("credit = %v, want saturation", e.state.credit)
	}
	if got := e.updateCredit(100 * time.Second); got != 1 {
		t.Fatalf("long-gap target = %d", got)
	}
	if got := e.updateCredit(-time.Second); got != 2 {
		t.Fatalf("negative gap target = %d", got)
	}
}

func TestEmberStandbyTTLBoundaries(t *testing.T) {
	for _, tc := range []struct {
		hs, ttl time.Duration
	}{
		{time.Nanosecond, 0},
		{time.Millisecond, 500 * time.Microsecond},
		{200 * time.Millisecond, 100 * time.Millisecond},
		{500 * time.Millisecond, 250 * time.Millisecond},
		{501 * time.Millisecond, time.Millisecond},
		{time.Second, 500 * time.Millisecond},
		{3 * time.Second, 2500 * time.Millisecond},
		{5 * time.Second, 4500 * time.Millisecond},
		{9100 * time.Millisecond, 8190 * time.Millisecond},
		{30 * time.Second, 27 * time.Second},
		{120 * time.Second, 27 * time.Second},
	} {
		if got := emberTTL(tc.hs); got != tc.ttl {
			t.Errorf("emberTTL(%v) = %v, want %v", tc.hs, got, tc.ttl)
		}
	}
}

func TestEmberBackoffCompletionOrder(t *testing.T) {
	now := time.Now()
	s := emberState{}
	generation := s.generation
	s.failed(generation, now)
	s.failed(generation, now.Add(time.Millisecond))
	s.failed(generation, now.Add(EmberBackoffMin))
	if !s.cooldownUntil.Equal(now.Add(EmberBackoffMin)) || s.backoff != EmberBackoffMin {
		t.Fatalf("same-batch failures did not coalesce: %+v", s)
	}
	stale := s.generation
	s.succeeded()
	s.failed(stale, now)
	if !s.cooldownUntil.IsZero() || s.backoff != 0 {
		t.Fatal("stale failure changed state after success")
	}
	now = now.Add(EmberBackoffMin)
	for _, want := range []time.Duration{3, 6, 12, 24, 30, 30} {
		s.failed(s.generation, now)
		if s.backoff != want*time.Second || !s.cooldownUntil.Equal(now.Add(want*time.Second)) {
			t.Fatalf("backoff = %v until %v, want %vs", s.backoff, s.cooldownUntil, want)
		}
		s.failed(s.generation, now.Add(time.Millisecond))
		now = s.cooldownUntil
	}
	old := s.generation
	s.succeeded()
	s.failed(old, now)
	if !s.cooldownUntil.IsZero() {
		t.Fatal("old generation was accepted")
	}
	s.failed(s.generation, now)
	if s.backoff != EmberBackoffMin {
		t.Fatal("success did not reset backoff")
	}
}

func TestEmberRefillCapsAndIndependentBudgets(t *testing.T) {
	started := make(chan context.Context, EmberTarget)
	release := make(chan struct{})
	var calls atomic.Int32
	e := newEmber(runtime.Settings{FlowSetupTimeout: time.Second, HandshakeTimeout: time.Minute}, func(ctx context.Context) (net.Conn, error) {
		calls.Add(1)
		started <- ctx
		select {
		case <-release:
			conn, _ := emberPipe(t)
			return conn, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	defer e.close(time.Now())
	for i := 0; i < EmberTarget; i++ {
		e.updateCredit(0)
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); e.refill() }()
	}
	wg.Wait()
	contexts := make([]context.Context, 0, EmberTarget)
	for i := 0; i < EmberTarget; i++ {
		contexts = append(contexts, <-started)
	}
	if got := calls.Load(); got != EmberTarget {
		t.Fatalf("preparations = %d, want %d", got, EmberTarget)
	}
	for i := 0; i < EmberTarget; i++ {
		ctx := contexts[i]
		deadline, ok := ctx.Deadline()
		budget := time.Until(deadline)
		if !ok || budget <= 0 || budget > time.Second+100*time.Millisecond {
			t.Fatalf("setup budget = %v, present=%v", budget, ok)
		}
	}
	if _, _, _, ok := e.claim(); ok {
		t.Fatal("claimed an establishing connection")
	}
	close(release)
	waitEmber(t, func() bool { return emberReadyCount(e) == EmberTarget })
	if conn, _, _, ok := e.claim(); !ok || conn == nil {
		t.Fatal("ready connection was not claimable")
	} else {
		_ = conn.Close()
	}
}

func TestEmberFIFOExpiryAndPublicationInvalidation(t *testing.T) {
	var mu sync.Mutex
	var peers []net.Conn
	e := newEmber(runtime.Settings{FlowSetupTimeout: emberTestLimit, HandshakeTimeout: time.Hour}, func(context.Context) (net.Conn, error) {
		local, remote := net.Pipe()
		mu.Lock()
		peers = append(peers, remote)
		mu.Unlock()
		return local, nil
	})
	defer e.close(time.Now())
	e.updateCredit(0)
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == 1 })
	first, firstPub, firstExpiry, ok := e.claim()
	if !ok || firstPub != 1 || !firstExpiry.After(time.Now()) {
		t.Fatal("invalid first claim metadata")
	}
	_ = first.Close()
	mu.Lock()
	firstPeer := peers[0]
	mu.Unlock()
	_ = firstPeer.Close()

	e.updateCredit(0)
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == 2 })
	e.updateCredit(0)
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == 3 })
	second, secondPub, _, ok := e.claim()
	if !ok || secondPub <= firstPub {
		t.Fatalf("second claim watermark = %d, ok=%v", secondPub, ok)
	}
	_ = second.Close()
	third, thirdPub, _, ok := e.claim()
	if !ok || thirdPub < secondPub {
		t.Fatal("third FIFO claim failed")
	}
	_ = third.Close()
	e.invalidate(thirdPub)
	if _, _, _, ok := e.claim(); ok {
		t.Fatal("invalidation retained publication at the claimed generation")
	}

	// A later publication survives invalidation by an older generation.
	waitEmber(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.state.active == 0
	})
	e.updateCredit(100 * time.Second)
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == 1 })
	later, pub, _, ok := e.claim()
	if !ok || pub <= secondPub {
		t.Fatal("later publication was not preserved")
	}
	_ = later.Close()
}

func TestEmberUnexpectedByteEOFAndTTLRetire(t *testing.T) {
	for _, mode := range []string{"byte", "eof", "ttl"} {
		t.Run(mode, func(t *testing.T) {
			client, peer := net.Pipe()
			hs := time.Hour
			if mode == "ttl" {
				hs = 4 * time.Millisecond
			}
			e := newEmber(runtime.Settings{FlowSetupTimeout: emberTestLimit, HandshakeTimeout: hs}, func(context.Context) (net.Conn, error) {
				return client, nil
			})
			defer e.close(time.Now())
			e.updateCredit(0)
			e.refill()
			waitEmber(t, func() bool { return emberReadyCount(e) == 1 })
			if mode == "byte" {
				_, _ = peer.Write([]byte{0xff})
			} else if mode == "eof" {
				_ = peer.Close()
			}
			waitEmber(t, func() bool { return emberReadyCount(e) == 0 })
			if _, _, _, ok := e.claim(); ok {
				t.Fatal("retired standby was claimable")
			}
			_ = peer.SetReadDeadline(time.Now().Add(time.Second))
			var one [1]byte
			if n, err := peer.Read(one[:]); n != 0 || err == nil {
				t.Fatalf("retired peer read = %d, %v; want closed", n, err)
			}
		})
	}
}

func TestEmberGracefulCloseWriteAndHardClose(t *testing.T) {
	client, peer := net.Pipe()
	instrumented := newEmberObservedConn(client, false)
	e := newEmber(runtime.Settings{FlowSetupTimeout: emberTestLimit, HandshakeTimeout: time.Hour}, func(context.Context) (net.Conn, error) {
		return instrumented, nil
	})
	e.updateCredit(0)
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == 1 })
	claimed, _, _, ok := e.claim()
	if !ok {
		t.Fatal("claim failed")
	}
	if got := instrumented.closeWrites.Load(); got != 0 {
		t.Fatalf("claimed standby received %d CloseWrite calls", got)
	}
	_ = claimed.Close()
	if got := instrumented.closeWrites.Load(); got != 0 {
		t.Fatal("claimant's connection was gracefully closed by Ember")
	}
	_ = peer.Close()

	// Expiry uses CloseWrite once and hard-closes after it.
	client, peer = net.Pipe()
	instrumented = newEmberObservedConn(client, true)
	e = newEmber(runtime.Settings{FlowSetupTimeout: emberTestLimit, HandshakeTimeout: 4 * time.Millisecond}, func(context.Context) (net.Conn, error) {
		return instrumented, nil
	})
	e.updateCredit(0)
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == 1 })
	waitEmber(t, func() bool { return emberReadyCount(e) == 0 && instrumented.closed.Load() })
	if got := instrumented.closeWrites.Load(); got != 1 {
		t.Fatalf("expiry CloseWrite calls = %d", got)
	}
	if !instrumented.closed.Load() {
		t.Fatal("expiry did not hard-close after CloseWrite")
	}
	e.close(time.Now())
	_ = peer.Close()
}

func TestEmberFallbackBackoffAndRecovery(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	e := newEmber(runtime.Settings{FlowSetupTimeout: 50 * time.Millisecond, HandshakeTimeout: time.Hour}, func(context.Context) (net.Conn, error) {
		if fail.Load() {
			return nil, errors.New("injected preparation failure")
		}
		conn, _ := emberPipe(t)
		return conn, nil
	})
	defer e.close(time.Now())
	e.updateCredit(0)
	e.refill()
	waitEmber(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.state.connecting == 0 && !e.state.cooldownUntil.IsZero()
	})
	e.mu.Lock()
	backoff := e.state.backoff
	e.mu.Unlock()
	if backoff != EmberBackoffMin {
		t.Fatalf("backoff = %v", backoff)
	}
	e.refill()
	time.Sleep(20 * time.Millisecond)
	e.mu.Lock()
	if e.state.connecting != 0 {
		t.Fatal("cooldown allowed new preparations")
	}
	e.mu.Unlock()
	// Move the monotonic deadline to now to avoid waiting out a real 3s test.
	e.mu.Lock()
	e.state.cooldownUntil = time.Now()
	e.state.credit = 0
	e.mu.Unlock()
	fail.Store(false)
	e.updateCredit(0)
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == 1 })
	e.mu.Lock()
	if e.state.backoff != 0 || !e.state.cooldownUntil.IsZero() {
		t.Fatal("successful preparation did not reset backoff")
	}
	e.mu.Unlock()
}

func TestEmberFallingCreditPreservesInventory(t *testing.T) {
	var calls atomic.Int32
	e := newEmber(runtime.Settings{FlowSetupTimeout: emberTestLimit, HandshakeTimeout: time.Hour}, func(context.Context) (net.Conn, error) {
		calls.Add(1)
		conn, _ := emberPipe(t)
		return conn, nil
	})
	defer e.close(time.Now())
	for i := 0; i < 3; i++ {
		e.updateCredit(0)
	}
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == 3 })
	e.mu.Lock()
	e.state.credit = EmberTarget
	e.mu.Unlock()
	e.updateCredit(100 * time.Second)
	e.refill()
	if got := emberReadyCount(e); got != 3 {
		t.Fatalf("inventory = %d, want existing 3", got)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("preparations = %d, want no extra work", got)
	}
}

func TestEmberConcurrentClaimsExactlyOnce(t *testing.T) {
	e := newEmber(runtime.Settings{FlowSetupTimeout: emberTestLimit, HandshakeTimeout: time.Hour}, func(context.Context) (net.Conn, error) {
		conn, _ := emberPipe(t)
		return conn, nil
	})
	defer e.close(time.Now())
	for i := 0; i < EmberTarget; i++ {
		e.updateCredit(0)
	}
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == EmberTarget })
	var wg sync.WaitGroup
	var hits atomic.Int32
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if conn, _, _, ok := e.claim(); ok {
				hits.Add(1)
				_ = conn.Close()
			}
		}()
	}
	wg.Wait()
	if got := hits.Load(); got != EmberTarget {
		t.Fatalf("claims = %d, want %d", got, EmberTarget)
	}
}

func TestEmberCloseCancelsAndReclaims(t *testing.T) {
	started := make(chan struct{}, EmberTarget)
	cancelled := make(chan struct{}, EmberTarget)
	e := newEmber(runtime.Settings{FlowSetupTimeout: time.Hour, HandshakeTimeout: time.Hour}, func(ctx context.Context) (net.Conn, error) {
		started <- struct{}{}
		<-ctx.Done()
		cancelled <- struct{}{}
		return nil, ctx.Err()
	})
	for i := 0; i < EmberTarget; i++ {
		e.updateCredit(0)
	}
	e.refill()
	for i := 0; i < EmberTarget; i++ {
		<-started
	}
	begin := time.Now()
	e.close(time.Now().Add(time.Second))
	if elapsed := time.Since(begin); elapsed > 500*time.Millisecond {
		t.Fatalf("close took %v", elapsed)
	}
	for i := 0; i < EmberTarget; i++ {
		select {
		case <-cancelled:
		default:
			t.Fatal("preparation did not observe immediate cancellation")
		}
	}
	e.refill()
	if got := emberReadyCount(e); got != 0 {
		t.Fatalf("closed inventory = %d", got)
	}
	waitEmber(t, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.state.connecting == 0 && e.state.active == 0
	})
}

func TestEmberRealTLSAuthFrameWithoutAcknowledgement(t *testing.T) {
	creds, err := wire.NewCredentials("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	cert := emberTestCertificate(t)
	clientRaw, serverRaw := net.Pipe()
	_ = serverRaw.SetDeadline(time.Now().Add(emberTestLimit))
	authRead := make(chan error, 1)
	go func() {
		server := tls.Server(serverRaw, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{wire.ALPN}})
		if err := server.Handshake(); err != nil {
			authRead <- err
			return
		}
		state := server.ConnectionState()
		exp, err := emberExporter(state)
		if err == nil {
			_, err = wire.ReadAuthFrame(server, creds, wire.AuthTLS, exp)
		}
		authRead <- err
		_, _ = io.Copy(io.Discard, server)
		_ = server.Close()
	}()
	e := newEmber(runtime.Settings{FlowSetupTimeout: emberTestLimit, HandshakeTimeout: time.Hour}, func(ctx context.Context) (net.Conn, error) {
		conn := tls.Client(clientRaw, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{wire.ALPN}})
		if err := conn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		state := conn.ConnectionState()
		exp, err := emberExporter(state)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != wire.ALPN {
			_ = conn.Close()
			return nil, errors.New("wrong TLS/ALPN")
		}
		if err := wire.WriteAuthFrame(conn, creds, wire.RoleVector, wire.AuthTLS, exp); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	})
	defer e.close(time.Now())
	e.updateCredit(0)
	e.refill()
	select {
	case err := <-authRead:
		if err != nil {
			t.Fatalf("server AuthFrame: %v", err)
		}
	case <-time.After(emberTestLimit):
		t.Fatal("standby waited for an authentication ACK")
	}
	waitEmber(t, func() bool { return emberReadyCount(e) == 1 })
	conn, _, _, ok := e.claim()
	if !ok {
		t.Fatal("real TLS standby not claimable")
	}
	_ = conn.Close()
}

func TestEmberCloseForcesBlockedCloseWrite(t *testing.T) {
	client, peer := net.Pipe()
	instrumented := newEmberObservedConn(client, true)
	e := newEmber(runtime.Settings{FlowSetupTimeout: emberTestLimit, HandshakeTimeout: 4 * time.Second}, func(context.Context) (net.Conn, error) {
		return instrumented, nil
	})
	defer e.close(time.Now())
	e.updateCredit(0)
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == 1 })
	// Force client.Close directly, as service shutdown does; close_notify cannot
	// extend the caller's deadline.
	_ = client.Close()
	e.close(time.Now())
	select {
	case <-instrumented.done:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("forced close did not promptly reclaim retiring socket")
	}
	_ = peer.Close()
}

func emberPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	local, remote := net.Pipe()
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	return local, remote
}

func emberTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "nowhere"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"nowhere"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func emberExporter(state tls.ConnectionState) (wire.Exporter, error) {
	var out wire.Exporter
	b, err := state.ExportKeyingMaterial(wire.ExporterLabel, []byte{}, wire.ExporterLen)
	if err == nil && copy(out[:], b) != wire.ExporterLen {
		err = errors.New("short exporter")
	}
	return out, err
}

type emberClientServer struct {
	index   int
	raw     net.Conn
	client  *emberObservedConn
	tls     *tls.Conn
	authed  chan struct{}
	request chan wire.FlowKind
	reply   chan wire.SetupResult
	done    chan struct{}
}

type emberClientHarness struct {
	t       *testing.T
	client  *Client
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	servers []*emberClientServer
	notify  chan *emberClientServer
	block   atomic.Bool
	unblock chan struct{}
	dialed  chan struct{}
}

func newEmberClientHarness(t *testing.T) *emberClientHarness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h := &emberClientHarness{t: t, ctx: ctx, cancel: cancel, notify: make(chan *emberClientServer, 32), unblock: make(chan struct{}), dialed: make(chan struct{}, 32)}
	cert := emberTestCertificate(t)
	creds, err := wire.NewCredentials("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		SharedKey:   "0123456789abcdef0123456789abcdef",
		PortalAddr:  "127.0.0.1:2000",
		TLS:         &tls.Config{InsecureSkipVerify: true},
		Ember:       true,
		UDPMode:     wire.UDPSocket,
		MorphCipher: morph.CipherChaCha,
		MorphGrade:  morph.GradeCore,
	}
	cfg.DialTCP = func(dialCtx context.Context, _ string) (net.Conn, error) {
		if h.block.Load() {
			h.dialed <- struct{}{}
			select {
			case <-h.unblock:
			case <-dialCtx.Done():
				return nil, dialCtx.Err()
			case <-h.ctx.Done():
				return nil, h.ctx.Err()
			}
		}
		local, remote := net.Pipe()
		observed := newEmberObservedConn(local, false)
		h.mu.Lock()
		server := &emberClientServer{index: len(h.servers), raw: remote, client: observed, authed: make(chan struct{}), request: make(chan wire.FlowKind, 1), reply: make(chan wire.SetupResult, 1), done: make(chan struct{})}
		h.servers = append(h.servers, server)
		h.mu.Unlock()
		server.tls = tls.Server(remote, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{wire.ALPN}})
		go h.serve(server, creds)
		h.notify <- server
		return observed, nil
	}
	h.client, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.client.rt.FlowSetupTimeout = emberTestLimit
	h.client.rt.HandshakeTimeout = time.Hour
	// The Ember is constructed before the test overrides these settings.
	h.client.ember.timeout = emberTestLimit
	h.client.ember.ttl = EmberMaxTTL
	t.Cleanup(func() {
		_ = h.client.Close()
		cancel()
		for _, server := range h.servers {
			_ = server.raw.Close()
		}
	})
	return h
}

func (h *emberClientHarness) serve(server *emberClientServer, creds *wire.Credentials) {
	defer close(server.done)
	defer server.raw.Close()
	_ = server.raw.SetDeadline(time.Now().Add(10 * time.Second))
	if err := server.tls.Handshake(); err != nil {
		return
	}
	exp, err := exportTLS(server.tls.ConnectionState())
	if err != nil {
		return
	}
	if _, err := wire.ReadAuthFrame(server.tls, creds, wire.AuthTLS, exp); err != nil {
		return
	}
	close(server.authed)
	kind, _, _, err := wire.ReadFlowRequestWithMode(server.tls, wire.UDPSocket)
	if err != nil {
		return
	}
	server.request <- kind
	go func() { _, _ = io.Copy(io.Discard, server.tls) }()
	select {
	case result := <-server.reply:
		_ = wire.WriteSetupResult(server.tls, result)
	case <-h.ctx.Done():
	}
}

func (h *emberClientHarness) next(t *testing.T) *emberClientServer {
	t.Helper()
	select {
	case server := <-h.notify:
		return server
	case <-time.After(emberTestLimit):
		t.Fatal("timed out waiting for TLS dial")
		return nil
	}
}

func (h *emberClientHarness) nextRequest(t *testing.T) *emberClientServer {
	t.Helper()
	for {
		server := h.next(t)
		h.waitAuthed(t, server)
		select {
		case kind := <-server.request:
			// The caller only needs to distinguish a request-bearing cold retry
			// from concurrently prepared standbys; put the kind back.
			server.request <- kind
			return server
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (h *emberClientHarness) waitAuthed(t *testing.T, server *emberClientServer) {
	t.Helper()
	select {
	case <-server.authed:
	case <-time.After(emberTestLimit):
		t.Fatal("TLS AuthFrame was not flushed")
	}
}

func (h *emberClientHarness) request(t *testing.T, server *emberClientServer) wire.FlowKind {
	t.Helper()
	select {
	case kind := <-server.request:
		return kind
	case <-time.After(emberTestLimit):
		t.Fatal("FlowRequest was not received")
		return 0
	}
}

func emberTestTarget(t *testing.T) wire.Target {
	t.Helper()
	target, err := wire.NewIPTarget(netip.MustParseAddr("127.0.0.1"), 80)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func TestEmberClientColdFlushRefillAndSharedFIFO(t *testing.T) {
	h := newEmberClientHarness(t)
	opened := make(chan error, 1)
	go func() {
		conn, err := h.client.OpenTCP(context.Background(), emberTestTarget(t))
		if conn != nil {
			_ = conn.Close()
		}
		opened <- err
	}()
	cold := h.next(t)
	// The cold dial has already returned. Hold any demand-triggered standby
	// dial so the assertion below observes the flush boundary deterministically
	// even when the test machine schedules the refill immediately.
	h.block.Store(true)
	h.waitAuthed(t, cold)
	if kind := h.request(t, cold); kind != wire.FlowTCP {
		t.Fatalf("cold request = %v", kind)
	}
	if got := emberReadyCount(h.client.ember); got != 0 {
		t.Fatalf("standby prepared before cold request flush: %d", got)
	}
	select {
	case <-h.dialed:
	case <-time.After(emberTestLimit):
		t.Fatal("cold request did not trigger a standby dial")
	}
	h.block.Store(false)
	close(h.unblock)
	standby := h.next(t)
	h.waitAuthed(t, standby)
	waitEmber(t, func() bool { return emberReadyCount(h.client.ember) == 1 })
	select {
	case err := <-opened:
		t.Fatalf("cold open returned before READY: %v", err)
	default:
	}
	cold.reply <- wire.SetupReady
	if err := <-opened; err != nil {
		t.Fatal(err)
	}

	// UDP claims the TCP-created standby; demand is counted once, not again
	// when the same open is claimed rather than cold.
	h.client.ember.mu.Lock()
	before := h.client.ember.state.credit
	beforeLast := h.client.ember.state.lastDemand
	h.client.ember.mu.Unlock()
	udpResult := make(chan error, 1)
	go func() {
		conn, err := h.client.OpenUDP(context.Background())
		if conn != nil {
			_ = conn.Close()
		}
		udpResult <- err
	}()
	if kind := h.request(t, standby); kind != wire.FlowUDP {
		t.Fatalf("shared FIFO request = %v, want UDP", kind)
	}
	standby.reply <- wire.SetupReady
	if err := <-udpResult; err != nil {
		t.Fatal(err)
	}
	h.client.ember.mu.Lock()
	after := h.client.ember.state.credit
	afterLast := h.client.ember.state.lastDemand
	h.client.ember.mu.Unlock()
	gap := afterLast.Sub(beforeLast)
	if gap < 0 {
		gap = 0
	}
	want := math.Min(float64(EmberTarget), before*math.Exp(-gap.Seconds()/EmberCreditTau.Seconds())+1)
	if math.Abs(after-want) > 1e-9 {
		t.Fatalf("credit after single demand = %.15f, want %.15f (before=%.15f gap=%v)", after, want, before, gap)
	}
}

func TestEmberClientInvalidRequestRetriesColdOnce(t *testing.T) {
	h := newEmberClientHarness(t)
	if err := emberClientPrime(t, h); err != nil {
		t.Fatal(err)
	}
	standby := h.next(t)
	h.waitAuthed(t, standby)
	waitEmber(t, func() bool { return emberReadyCount(h.client.ember) == 1 })
	h.client.ember.mu.Lock()
	h.client.ember.state.cooldownUntil = time.Now().Add(time.Hour)
	before := h.client.ember.state.credit
	beforeLast := h.client.ember.state.lastDemand
	h.client.ember.mu.Unlock()
	result := make(chan error, 1)
	go func() {
		conn, err := h.client.OpenTCP(context.Background(), emberTestTarget(t))
		if conn != nil {
			_ = conn.Close()
		}
		result <- err
	}()
	h.request(t, standby)
	standby.reply <- wire.SetupInvalidRequest
	retry := h.nextRequest(t)
	if kind := h.request(t, retry); kind != wire.FlowTCP {
		t.Fatalf("retry request = %v", kind)
	}
	retry.reply <- wire.SetupReady
	if err := <-result; err != nil {
		t.Fatalf("cold retry failed: %v", err)
	}
	h.client.ember.mu.Lock()
	after := h.client.ember.state.credit
	afterLast := h.client.ember.state.lastDemand
	h.client.ember.mu.Unlock()
	gap := afterLast.Sub(beforeLast)
	if gap < 0 {
		gap = 0
	}
	want := math.Min(float64(EmberTarget), before*math.Exp(-gap.Seconds()/EmberCreditTau.Seconds())+1)
	if math.Abs(after-want) > 1e-9 {
		t.Fatalf("credit after single demand = %.15f, want %.15f (before=%.15f gap=%v)", after, want, before, gap)
	}
	select {
	case <-h.notify:
		t.Fatal("InvalidRequest caused more than one cold retry")
	case <-time.After(30 * time.Millisecond):
	}
}

func TestEmberClientInvalidRequestRetryUsesOriginalDeadline(t *testing.T) {
	h := newEmberClientHarness(t)
	if err := emberClientPrime(t, h); err != nil {
		t.Fatal(err)
	}
	standby := h.next(t)
	h.waitAuthed(t, standby)
	waitEmber(t, func() bool { return emberReadyCount(h.client.ember) == 1 })
	h.client.ember.mu.Lock()
	h.client.ember.state.cooldownUntil = time.Now().Add(time.Hour)
	h.client.ember.mu.Unlock()
	h.client.rt.FlowSetupTimeout = 200 * time.Millisecond
	started := time.Now()
	result := make(chan error, 1)
	go func() {
		_, err := h.client.OpenTCP(context.Background(), emberTestTarget(t))
		result <- err
	}()
	h.request(t, standby)
	time.Sleep(80 * time.Millisecond)
	standby.reply <- wire.SetupInvalidRequest
	retry := h.nextRequest(t)
	h.request(t, retry)
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("blackholed retry unexpectedly succeeded")
		}
		if elapsed := time.Since(started); elapsed < 180*time.Millisecond || elapsed > 500*time.Millisecond {
			t.Fatalf("retry used a fresh deadline: elapsed %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("retry exceeded the original setup deadline: elapsed %v", time.Since(started))
	}
	select {
	case <-h.notify:
		t.Fatal("timed-out InvalidRequest path retried again")
	default:
	}
}

func TestEmberClientNonRetryableSetupResults(t *testing.T) {
	for _, setup := range []wire.SetupResult{wire.SetupDialFailed, wire.SetupFlowLimit} {
		t.Run(setup.Error(), func(t *testing.T) {
			h := newEmberClientHarness(t)
			if err := emberClientPrime(t, h); err != nil {
				t.Fatal(err)
			}
			standby := h.next(t)
			h.waitAuthed(t, standby)
			waitEmber(t, func() bool { return emberReadyCount(h.client.ember) == 1 })
			h.client.ember.mu.Lock()
			h.client.ember.state.cooldownUntil = time.Now().Add(time.Hour)
			h.client.ember.mu.Unlock()
			result := make(chan error, 1)
			go func() {
				_, err := h.client.OpenTCP(context.Background(), emberTestTarget(t))
				result <- err
			}()
			h.request(t, standby)
			standby.reply <- setup
			err := <-result
			var setupErr wire.SetupError
			if !errors.As(err, &setupErr) || setupErr.Result != setup {
				t.Fatalf("error = %v, want SetupError(%v)", err, setup)
			}
			select {
			case <-h.notify:
				t.Fatal("non-retryable result caused a cold retry")
			case <-time.After(30 * time.Millisecond):
			}
		})
	}
}

func TestEmberClientTransportFailureInvalidatesClaimTimeReadyAndPreservesInflight(t *testing.T) {
	h := newEmberClientHarness(t)
	e := h.client.ember
	var mu sync.Mutex
	var peers []net.Conn
	gate := make(chan struct{})
	var preparations atomic.Int32
	e.prepare = func(ctx context.Context) (net.Conn, error) {
		local, remote := net.Pipe()
		mu.Lock()
		peers = append(peers, remote)
		mu.Unlock()
		if preparations.Add(1) <= 3 {
			return local, nil
		}
		select {
		case <-gate:
			return local, nil
		case <-ctx.Done():
			_ = local.Close()
			return nil, ctx.Err()
		}
	}
	defer func() {
		close(gate)
		mu.Lock()
		for _, peer := range peers {
			_ = peer.Close()
		}
		mu.Unlock()
	}()
	for i := 0; i < 3; i++ {
		e.updateCredit(0)
		e.refill()
		waitEmber(t, func() bool { return emberReadyCount(e) == i+1 })
	}
	e.updateCredit(0)
	e.refill()
	waitEmber(t, func() bool {
		connecting, _ := emberCounts(e)
		return connecting == 1
	})
	result := make(chan error, 1)
	go func() {
		_, err := h.client.OpenUDP(context.Background())
		result <- err
	}()
	mu.Lock()
	claimedPeer := peers[0]
	mu.Unlock()
	if kind, _, _, err := wire.ReadFlowRequestWithMode(claimedPeer, wire.UDPSocket); err != nil || kind != wire.FlowUDP {
		t.Fatalf("claimed request = %v, %v", kind, err)
	}
	_ = claimedPeer.Close()
	if err := <-result; err == nil {
		t.Fatal("transport failure was not returned")
	}
	connecting, ready := emberCounts(e)
	if ready != 0 || connecting == 0 {
		t.Fatalf("after invalidate: ready=%d connecting=%d, want claim-time standbys invalidated and inflight preserved", ready, connecting)
	}
}

func TestEmberClientCloseCancelsPreparationsAndStandbys(t *testing.T) {
	h := newEmberClientHarness(t)
	if err := emberClientPrime(t, h); err != nil {
		t.Fatal(err)
	}
	standby := h.next(t)
	h.waitAuthed(t, standby)
	waitEmber(t, func() bool { return emberReadyCount(h.client.ember) == 1 })
	h.block.Store(true)
	h.client.ember.updateCredit(0)
	h.client.ember.refill()
	select {
	case <-h.dialed:
	case <-time.After(emberTestLimit):
		t.Fatal("inflight dial did not start")
	}
	if err := h.client.Close(); err != nil {
		t.Fatal(err)
	}
	if !standby.client.closed.Load() {
		t.Fatal("Close did not hard-close the standby socket")
	}
	waitEmber(t, func() bool {
		h.client.ember.mu.Lock()
		defer h.client.ember.mu.Unlock()
		return h.client.ember.state.connecting == 0 && h.client.ember.state.active == 0
	})
	if _, err := h.client.OpenTCP(context.Background(), emberTestTarget(t)); !errors.Is(err, errClientClosed) {
		t.Fatalf("OpenTCP after Close = %v, want errClientClosed", err)
	}
}

func TestEmberClientClaimedTimeoutPreservesLaterAndInflight(t *testing.T) {
	h := newEmberClientHarness(t)
	e := h.client.ember
	var mu sync.Mutex
	var peers []net.Conn
	gate := make(chan struct{})
	var releaseGate sync.Once
	var preparations atomic.Int32
	e.prepare = func(ctx context.Context) (net.Conn, error) {
		local, remote := net.Pipe()
		mu.Lock()
		peers = append(peers, remote)
		mu.Unlock()
		if preparations.Add(1) <= 2 {
			return local, nil
		}
		select {
		case <-gate:
			return local, nil
		case <-ctx.Done():
			_ = local.Close()
			return nil, ctx.Err()
		}
	}
	defer func() {
		releaseGate.Do(func() { close(gate) })
		mu.Lock()
		for _, peer := range peers {
			_ = peer.Close()
		}
		mu.Unlock()
	}()
	for i := 0; i < 2; i++ {
		e.updateCredit(0)
		e.refill()
		waitEmber(t, func() bool { return emberReadyCount(e) == i+1 })
	}
	e.updateCredit(0)
	e.refill()
	waitEmber(t, func() bool {
		connecting, _ := emberCounts(e)
		return connecting == 1
	})
	e.mu.Lock()
	e.state.cooldownUntil = time.Now().Add(time.Hour)
	e.mu.Unlock()
	h.client.rt.FlowSetupTimeout = 50 * time.Millisecond
	result := make(chan error, 1)
	go func() {
		_, err := h.client.OpenUDP(context.Background())
		result <- err
	}()
	mu.Lock()
	claimedPeer := peers[0]
	mu.Unlock()
	if kind, _, _, err := wire.ReadFlowRequestWithMode(claimedPeer, wire.UDPSocket); err != nil || kind != wire.FlowUDP {
		t.Fatalf("claimed request = %v, %v", kind, err)
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("blackholed claimed setup unexpectedly succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("claimed setup did not honor its deadline")
	}
	connecting, ready := emberCounts(e)
	if ready != 0 || connecting != 1 {
		t.Fatalf("after timeout: ready=%d connecting=%d, want all claim-time standbys invalidated and inflight preserved", ready, connecting)
	}
	// Publish only after the failed claim's invalidation completed. The new
	// standby must survive and remain fully usable.
	releaseGate.Do(func() { close(gate) })
	waitEmber(t, func() bool { return emberReadyCount(e) == 1 })
	later, publication, _, ok := e.claim()
	if !ok || publication <= 2 {
		t.Fatalf("post-claim publication = %d, ok=%v", publication, ok)
	}
	mu.Lock()
	laterPeer := peers[2]
	mu.Unlock()
	stage1AssertEcho(t, later, laterPeer)
	_ = later.Close()
}

func emberClientPrime(t *testing.T, h *emberClientHarness) error {
	t.Helper()
	result := make(chan error, 1)
	go func() {
		conn, err := h.client.OpenTCP(context.Background(), emberTestTarget(t))
		if conn != nil {
			_ = conn.Close()
		}
		result <- err
	}()
	cold := h.next(t)
	h.waitAuthed(t, cold)
	h.request(t, cold)
	cold.reply <- wire.SetupReady
	return <-result
}

func emberCounts(e *ember) (connecting, ready int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.connecting, len(e.state.ready)
}

func emberReadyCount(e *ember) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.state.ready)
}

func waitEmber(t *testing.T, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(emberTestLimit)
	for time.Now().Before(deadline) {
		if predicate() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("timed out waiting for Ember state")
}

type emberObservedConn struct {
	net.Conn
	closeWrites atomic.Int32
	closed      atomic.Bool
	closeOnce   sync.Once
	done        chan struct{}
	blockWrite  bool
}

func (c *emberObservedConn) CloseWrite() error {
	c.closeWrites.Add(1)
	if c.blockWrite {
		<-c.done
		return io.EOF
	}
	return nil
}

func newEmberObservedConn(conn net.Conn, blockWrite bool) *emberObservedConn {
	return &emberObservedConn{Conn: conn, done: make(chan struct{}), blockWrite: blockWrite}
}

func (c *emberObservedConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.done)
	})
	return c.Conn.Close()
}
