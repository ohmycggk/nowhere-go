package portal

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/morph"
	"github.com/ohmycggk/nowhere-go/runtime"
	"github.com/ohmycggk/nowhere-go/vector"
	"github.com/ohmycggk/nowhere-go/wire"
)

const tlsTimeoutTestKey = "0123456789abcdef0123456789abcdef"

type tlsTimeoutDials struct {
	count atomic.Int32
	conns chan net.Conn
}

func (d *tlsTimeoutDials) dial(ctx context.Context, addr string) (net.Conn, error) {
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	d.count.Add(1)
	d.conns <- raw
	return raw, nil
}

func (d *tlsTimeoutDials) next(t *testing.T) net.Conn {
	t.Helper()
	select {
	case conn := <-d.conns:
		return conn
	case <-time.After(2 * time.Second):
		t.Fatal("TLS dial was not observed")
		return nil
	}
}

type tlsTimeoutPortal struct {
	srv    *Server
	addr   string
	dials  *tlsTimeoutDials
	cancel context.CancelFunc
}

func newTLSTimeoutPortal(t *testing.T, morphing bool, hs, fs time.Duration) *tlsTimeoutPortal {
	t.Helper()
	t.Setenv(runtime.EnvHandshakeTimeout, hs.String())
	t.Setenv(runtime.EnvFlowSetupTimeout, fs.String())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		SharedKey:   tlsTimeoutTestKey,
		Morph:       morphing,
		MorphCipher: morph.CipherChaCha,
		MorphGrade:  morph.GradeFull,
		TLS:         &tls.Config{Certificates: []tls.Certificate{testCert(t)}},
		Upstream:    Direct{},
	})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		select {
		case <-serveDone:
		case <-time.After(2 * time.Second):
			t.Error("Portal Serve did not stop")
		}
	})
	return &tlsTimeoutPortal{
		srv:    srv,
		addr:   ln.Addr().String(),
		cancel: cancel,
		dials: &tlsTimeoutDials{
			conns: make(chan net.Conn, 16),
		},
	}
}

func (p *tlsTimeoutPortal) vector(t *testing.T, ember bool) *vector.Client {
	t.Helper()
	client, err := vector.New(vector.Config{
		SharedKey:   tlsTimeoutTestKey,
		Morph:       p.srv.keys != nil,
		MorphCipher: morph.CipherChaCha,
		MorphGrade:  morph.GradeFull,
		PortalAddr:  p.addr,
		TLS:         &tls.Config{InsecureSkipVerify: true, ServerName: "nowhere"},
		Ember:       ember,
		DialTCP:     p.dials.dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// waitTLSEmberStandby observes the Ember refill dial. AuthFrame has no wire
// acknowledgement and vector.Client intentionally keeps its inventory private;
// callers then wait through the requested boundary before claiming.
func waitTLSEmberStandby(t *testing.T, p *tlsTimeoutPortal) {
	t.Helper()
	_ = p.dials.next(t)
}

func tlsTimeoutEchoTarget(t *testing.T) wire.Target {
	t.Helper()
	echo := echoServer(t)
	host, port, _ := net.SplitHostPort(echo)
	target, err := wire.NewIPTarget(netip.MustParseAddr(host), mustPort(t, port))
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func tlsTimeoutEcho(t *testing.T, conn net.Conn) {
	t.Helper()
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("flow write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("flow read: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("flow echo = %q, want ping", buf)
	}
}

func primeTLSEmber(t *testing.T, p *tlsTimeoutPortal, client *vector.Client, target wire.Target) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := client.OpenTCP(ctx, target)
	if err != nil {
		t.Fatalf("prime OpenTCP: %v", err)
	}
	// Consume the initial dial so waitTLSEmberStandby observes the refill,
	// not the connection just claimed by OpenTCP.
	_ = p.dials.next(t)
	return conn
}

func assertNoTLSRecordError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	text := strings.ToLower(err.Error())
	for _, forbidden := range []string{"bad record mac", "record overflow", "decryption error", "decrypt: "} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("TLS record corruption instead of clean setup rejection: %v", err)
		}
	}
}

func isTLSPeerCloseError(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET)
}

// authenticateTLSDial deliberately stops after AuthFrame, before FlowRequest.
func authenticateTLSDial(t *testing.T, p *tlsTimeoutPortal) *tls.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	raw, err := p.dials.dial(ctx, p.addr)
	if err != nil {
		t.Fatal(err)
	}
	if p.srv.keys != nil {
		raw, err = morph.WrapTCPClient(raw, *p.srv.keys)
		if err != nil {
			t.Fatal(err)
		}
	}
	conn := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "nowhere",
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		NextProtos:         []string{wire.ALPN},
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		t.Fatalf("TLS handshake: %v", err)
	}
	exp, err := exportState(conn.ConnectionState())
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	creds, err := wire.NewCredentials(tlsTimeoutTestKey)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	if err := wire.WriteAuthFrame(conn, creds, wire.RoleVector, wire.AuthTLS, exp); err != nil {
		_ = conn.Close()
		t.Fatalf("write AuthFrame: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	return conn
}

func TestTLSAuthenticatedStandbyOutlivesShortFlowSetupTimeout(t *testing.T) {
	for _, tc := range []struct {
		name  string
		morph bool
	}{
		{name: "morph_chacha_full", morph: true},
		{name: "plain", morph: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTLSTimeoutPortal(t, tc.morph, 2*time.Second, 100*time.Millisecond)
			target := tlsTimeoutEchoTarget(t)
			conn := authenticateTLSDial(t, p)
			defer conn.Close()

			// This must be a real timer: the assertion is that the authenticated
			// standby remains usable after the old 100ms deadline has elapsed.
			timer := time.NewTimer(275 * time.Millisecond)
			<-timer.C
			if err := wire.WriteFlowRequestWithMode(conn, wire.FlowTCP, wire.UDPSocket, target); err != nil {
				t.Fatalf("FlowRequest on standby older than FlowSetupTimeout: %v", err)
			}
			result, err := wire.ReadSetupResult(conn)
			if err != nil {
				t.Fatalf("SetupResult on standby older than FlowSetupTimeout: %v", err)
			}
			if result != wire.SetupReady {
				t.Fatalf("SetupResult = %v, want Ready", result)
			}
			tlsTimeoutEcho(t, conn)
			if got := p.dials.count.Load(); got != 1 {
				t.Fatalf("TLS dials = %d, want 1 (the original authenticated standby)", got)
			}
		})
	}
}

func TestTLSValidLateFlowRequestGetsCleanRejection(t *testing.T) {
	for _, tc := range []struct {
		name  string
		morph bool
	}{
		{name: "morph_chacha_full", morph: true},
		{name: "plain", morph: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTLSTimeoutPortal(t, tc.morph, 120*time.Millisecond, 2*time.Second)
			target := tlsTimeoutEchoTarget(t)
			conn := authenticateTLSDial(t, p)
			defer conn.Close()

			timer := time.NewTimer(180 * time.Millisecond)
			<-timer.C
			// Read Portal's rejection directly first: a late write can race with
			// the peer close, but these reads must prove both TLS records decrypt
			// cleanly (SetupInvalidRequest at seq=0, close_notify at seq=1) with
			// no bad record MAC.
			result, err := wire.ReadSetupResult(conn)
			assertNoTLSRecordError(t, err)
			if err != nil {
				t.Fatalf("direct SetupResult after Portal timeout: %v", err)
			}
			if result != wire.SetupInvalidRequest {
				t.Fatalf("direct SetupResult after Portal timeout = %v, want SetupInvalidRequest", result)
			}
			var b [1]byte
			if _, err := conn.Read(b[:]); err == nil {
				t.Fatal("TLS standby returned data after Portal close_notify")
			} else {
				assertNoTLSRecordError(t, err)
				if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, net.ErrClosed) {
					t.Fatalf("TLS standby read after close_notify: %v", err)
				}
			}

			if err := wire.WriteFlowRequestWithMode(conn, wire.FlowTCP, wire.UDPSocket, target); err != nil {
				assertNoTLSRecordError(t, err)
				if !isTLSPeerCloseError(err) {
					t.Fatalf("late FlowRequest write: %v", err)
				}
			} else {
				result, err := wire.ReadSetupResult(conn)
				assertNoTLSRecordError(t, err)
				if err != nil {
					if !isTLSPeerCloseError(err) {
						t.Fatalf("late FlowRequest result: %v", err)
					}
					return
				}
				if result != wire.SetupInvalidRequest {
					t.Fatalf("late FlowRequest result = %v, want SetupInvalidRequest", result)
				}
			}
		})
	}
}

func TestTLSEmberClaimAtPortalTimeoutRecoversCleanly(t *testing.T) {
	for _, tc := range []struct {
		name  string
		morph bool
	}{
		{name: "morph_chacha_full", morph: true},
		{name: "plain", morph: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, attempt := range []struct {
				name  string
				delay time.Duration
			}{
				{name: "boundary", delay: 110 * time.Millisecond},
				{name: "after_timeout", delay: 180 * time.Millisecond},
			} {
				t.Run(attempt.name, func(t *testing.T) {
					p := newTLSTimeoutPortal(t, tc.morph, 120*time.Millisecond, 2*time.Second)
					// Keep Ember standby alive while Portal's short setup timer
					// fires; using Portal's 120ms budget would give a 60ms TTL.
					t.Setenv(runtime.EnvHandshakeTimeout, "30s")
					client := p.vector(t, true)
					target := tlsTimeoutEchoTarget(t)
					prime := primeTLSEmber(t, p, client, target)
					waitTLSEmberStandby(t, p)
					_ = prime.Close()

					timer := time.NewTimer(attempt.delay)
					<-timer.C
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					conn, err := client.OpenTCP(ctx, target)
					assertNoTLSRecordError(t, err)
					if err != nil {
						t.Fatalf("Ember claim did not recover: %v", err)
					}
					tlsTimeoutEcho(t, conn)
					got := p.dials.count.Load()
					if got < 2 {
						t.Fatalf("TLS dials = %d, want prime plus claim/cold recovery", got)
					}
					if attempt.name == "after_timeout" && got < 3 {
						t.Fatalf("TLS dials = %d after Portal timeout, want at least 3 including recovery", got)
					}
				})
			}
		})
	}
}

func TestTLSShutdownClosesIdleAuthenticatedStandbyPromptly(t *testing.T) {
	for _, tc := range []struct {
		name  string
		morph bool
	}{
		{name: "morph_chacha_full", morph: true},
		{name: "plain", morph: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTLSTimeoutPortal(t, tc.morph, 30*time.Second, 2*time.Second)
			conn := authenticateTLSDial(t, p)
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))

			start := time.Now()
			p.cancel()
			var b [1]byte
			_, err := conn.Read(b[:])
			elapsed := time.Since(start)
			assertNoTLSRecordError(t, err)
			if err == nil {
				t.Fatal("idle authenticated TLS standby returned data during shutdown")
			}
			if elapsed >= time.Second {
				t.Fatalf("idle TLS standby shutdown took %v, want <1s", elapsed)
			}
			if !isTLSPeerCloseError(err) {
				t.Fatalf("idle TLS standby shutdown read: %v", err)
			}
			t.Logf("idle authenticated TLS standby closed in %v (%v)", elapsed, err)
		})
	}
}
