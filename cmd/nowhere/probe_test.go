package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/nw2/wire"
	"github.com/ohmycggk/nowhere-go/vector"
	nw3wire "github.com/ohmycggk/nowhere-go/wire"
	"github.com/quic-go/quic-go"
)

func TestProbeFailureReasonClassifiesWithoutEchoingSecrets(t *testing.T) {
	const (
		key     = "0123456789abcdef0123456789abcdef"
		pass    = "socks-password-do-not-print"
		url     = "vector://" + key + ":user@" + pass + "@portal.example:443"
		forged  = "secret\n Reason  injected"
		private = "/private/credential/path"
	)
	secretErr := func(err error) error {
		return fmt.Errorf("%s %s %s %s: %w", url, forged, private, pass, err)
	}
	tests := []struct {
		name string
		err  error
		quic bool
		want string
	}{
		{
			name: "pin mismatch",
			err:  secretErr(fmt.Errorf("certificate detail: %w", wire.ErrCertificatePinMismatch)),
			want: "TLS/Morph handshake failed: server certificate fingerprint mismatch",
		},
		{
			name: "certificate validation",
			err:  secretErr(x509.UnknownAuthorityError{}),
			want: "TLS/Morph handshake failed: certificate validation failed",
		},
		{
			name: "TLS certificate verification wrapper",
			err: secretErr(&tls.CertificateVerificationError{
				Err: x509.CertificateInvalidError{Reason: x509.Expired},
			}),
			want: "TLS/Morph handshake failed: certificate validation failed",
		},
		{
			name: "dial timeout",
			err: secretErr(&net.OpError{
				Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "secret", IsTimeout: true},
			}),
			want: "Portal DNS resolution timed out",
		},
		{
			name: "DNS has no address",
			err: secretErr(&net.DNSError{
				Err: "secret", IsNotFound: true,
			}),
			want: "No usable Portal address",
		},
		{
			name: "TCP dial timeout",
			err: secretErr(&net.OpError{
				Op: "dial", Net: "tcp", Source: &net.TCPAddr{}, Addr: &net.TCPAddr{},
				Err: os.ErrDeadlineExceeded,
			}),
			want: "Portal dial timed out",
		},
		{
			name: "connection refused",
			err: secretErr(&net.OpError{
				Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED),
			}),
			want: "Portal dial failed: connection refused",
		},
		{
			name: "TLS handshake timeout",
			err: secretErr(&net.OpError{
				Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded,
			}),
			want: "TLS/Morph handshake timed out",
		},
		{
			name: "TLS ALPN rejected",
			err:  secretErr(errors.New("nw3: TLS handshake rejected")),
			want: "Portal did not negotiate nw3 ALPN",
		},
		{
			name: "TLS protocol error",
			err: secretErr(&tls.RecordHeaderError{
				Msg: "secret TLS record detail",
			}),
			want: "TLS/Morph handshake failed: TLS protocol error",
		},
		{
			name: "TLS no application protocol alert",
			err:  secretErr(errors.New("remote error: tls: no application protocol")),
			want: "Portal did not negotiate nw3 ALPN",
		},
		{
			name: "TLS alert suffix is never echoed",
			err:  secretErr(errors.New("remote error: tls: handshake failure " + key + "\n Reason  forged")),
			want: "TLS/Morph handshake failed: peer sent a TLS alert",
		},
		{
			name: "setup result read EOF",
			err:  secretErr(&vector.SetupReadError{Err: io.ErrUnexpectedEOF}),
			want: "Failed to read setup result: unexpected end of stream",
		},
		{
			name: "setup result read invalid byte",
			err:  secretErr(&vector.SetupReadError{Err: errors.New("nw3: invalid setup result")}),
			want: "Failed to read setup result: invalid setup result",
		},
		{
			name: "setup result read timeout",
			err:  secretErr(&vector.SetupReadError{Err: context.DeadlineExceeded}),
			want: "Failed to read setup result: operation timed out",
		},
		{
			name: "setup result QUIC stream failure",
			err: secretErr(&vector.SetupReadError{Err: &quic.StreamError{
				StreamID: 4, Remote: true, ErrorCode: 42,
			}}),
			quic: true,
			want: "Failed to read setup result: QUIC stream failed",
		},
		{
			name: "unexpected EOF",
			err:  secretErr(io.ErrUnexpectedEOF),
			want: "Flow setup failed: unexpected end of stream",
		},
		{
			name: "invalid setup result",
			err:  secretErr(errors.New("nw3: invalid setup result")),
			want: "Invalid setup result",
		},
		{
			name: "cancelled",
			err:  secretErr(context.Canceled),
			want: "Flow setup cancelled",
		},
		{
			name: "setup timeout",
			err:  secretErr(context.DeadlineExceeded),
			want: "Flow setup timed out",
		},
		{
			name: "unknown transport",
			err:  secretErr(errors.New("unknown transport detail")),
			want: "Connection failed",
		},
		{
			name: "known protocol error",
			err:  secretErr(errors.New("nw3: authentication stream was not stream 0")),
			quic: true,
			want: "Flow protocol failed",
		},
		{
			name: "protocol sentinel",
			err:  secretErr(errors.New("flow protocol failed")),
			want: "Flow protocol failed",
		},
		{
			name: "TLS exporter failure",
			err:  secretErr(errors.New("nw3: short exporter")),
			want: "TLS/Morph handshake failed: TLS exporter failed",
		},
		{
			name: "QUIC handshake timeout",
			err:  secretErr(&quic.HandshakeTimeoutError{}),
			quic: true,
			want: "QUIC handshake timed out",
		},
		{
			name: "QUIC idle timeout",
			err:  secretErr(&quic.IdleTimeoutError{}),
			quic: true,
			want: "QUIC connection timed out",
		},
		{
			name: "QUIC ALPN rejected",
			err:  secretErr(errors.New("nw3: QUIC handshake rejected")),
			quic: true,
			want: "Portal did not negotiate nw3 ALPN",
		},
		{
			name: "QUIC ALPN alert",
			err: secretErr(&quic.TransportError{
				Remote: true, ErrorCode: 0x100 + 120, ErrorMessage: forged,
			}),
			quic: true,
			want: "Portal did not negotiate nw3 ALPN",
		},
		{
			name: "QUIC certificate code alone is not certificate evidence",
			err: secretErr(&quic.TransportError{
				Remote: true, ErrorCode: 0x100 + 46, ErrorMessage: private,
			}),
			quic: true,
			want: "QUIC connection failed: QUIC transport error",
		},
		{
			name: "QUIC handshake code alone is not handshake evidence",
			err: secretErr(&quic.TransportError{
				Remote: true, ErrorCode: 0x100 + 40, ErrorMessage: pass,
			}),
			quic: true,
			want: "QUIC connection failed: QUIC transport error",
		},
		{
			name: "QUIC bad certificate code alone is not certificate evidence",
			err: secretErr(&quic.TransportError{
				Remote: true, ErrorCode: 0x100 + 42, ErrorMessage: pass,
			}),
			quic: true,
			want: "QUIC connection failed: QUIC transport error",
		},
		{
			name: "QUIC verified pin reason",
			err: secretErr(&quic.TransportError{
				Remote: true, ErrorCode: quic.InternalError,
				ErrorMessage: "unexpected error: server certificate pin mismatch",
			}),
			quic: true,
			want: "server certificate fingerprint mismatch",
		},
		{
			name: "QUIC invalid peer certificate reason",
			err: secretErr(&quic.TransportError{
				Remote: true, ErrorCode: quic.InternalError,
				ErrorMessage: "invalid peer certificate: " + private,
			}),
			quic: true,
			want: "certificate validation failed",
		},
		{
			name: "QUIC transport error discards remote reason",
			err: secretErr(&quic.TransportError{
				Remote: true, ErrorCode: quic.ProtocolViolation, ErrorMessage: "server certificate pin mismatch " + key,
			}),
			quic: true,
			want: "QUIC connection failed: QUIC transport error",
		},
		{
			name: "QUIC application reason is not a pin mismatch",
			err: secretErr(&quic.ApplicationError{
				Remote: true, ErrorCode: 42, ErrorMessage: "unexpected error: server certificate pin mismatch",
			}),
			quic: true,
			want: "QUIC connection closed",
		},
		{
			name: "QUIC stream failure is distinct from application close",
			err: secretErr(&quic.StreamError{
				StreamID: 8, Remote: true, ErrorCode: 42,
			}),
			quic: true,
			want: "QUIC stream failed",
		},
		{
			name: "QUIC reset",
			err:  secretErr(&quic.StatelessResetError{}),
			quic: true,
			want: "QUIC connection reset",
		},
		{
			name: "QUIC version negotiation",
			err:  secretErr(&quic.VersionNegotiationError{}),
			quic: true,
			want: "QUIC handshake failed: protocol version negotiation failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := probeFailureReason(tt.err, tt.quic)
			if got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
			assertNoProbeSecrets(t, got)
		})
	}
}

func TestProbeCleanupReasonClassifiesWithoutEchoingSecrets(t *testing.T) {
	const secret = "shared-key socks-password /private/credential/path"
	tests := []struct {
		name string
		err  error
		quic bool
		want string
	}{
		{
			name: "unexpected EOF",
			err:  fmt.Errorf("%s: %w", secret, io.ErrUnexpectedEOF),
			want: "Flow close failed: unexpected end of stream",
		},
		{
			name: "timeout",
			err:  fmt.Errorf("%s: %w", secret, &net.OpError{Op: "close", Err: os.ErrDeadlineExceeded}),
			want: "Flow close timed out",
		},
		{
			name: "QUIC reset",
			err:  fmt.Errorf("%s: %w", secret, &quic.StatelessResetError{}),
			quic: true,
			want: "Flow close failed: QUIC connection reset",
		},
		{
			name: "unknown",
			err:  fmt.Errorf("%s: authentication failed", secret),
			want: "Flow close failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := cleanupFailureReason(tt.err, tt.quic)
			if got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
			assertNoProbeSecrets(t, got)
		})
	}
}

func TestProbeClientCleanupReasonClassifiesWithoutEchoingSecrets(t *testing.T) {
	const secret = "client shared-key /private/credential/path"
	tests := []struct {
		name string
		err  error
		quic bool
		want string
	}{
		{
			name: "timeout",
			err:  fmt.Errorf("%s: %w", secret, context.DeadlineExceeded),
			want: "Client close timed out",
		},
		{
			name: "failure",
			err:  fmt.Errorf("%s: %w", secret, io.ErrUnexpectedEOF),
			want: "Client close failed: unexpected end of stream",
		},
		{
			name: "unknown",
			err:  fmt.Errorf("%s: authentication failed", secret),
			want: "Client close failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := clientCleanupFailureReason(tt.err, tt.quic)
			if got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
			assertNoProbeSecrets(t, got)
		})
	}
}

func TestProbeBoundedCloseReturnsWithinTimeout(t *testing.T) {
	release := make(chan struct{})
	finished := make(chan struct{})
	started := time.Now()
	err := boundedProbeClose(5*time.Millisecond, func() error {
		<-release
		close(finished)
		return nil
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("bounded close error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("bounded close waited %v for a blocked close", elapsed)
	}
	close(release)
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("blocked close did not finish after release")
	}
}

func TestProbeBoundedClosePreservesResult(t *testing.T) {
	want := errors.New("private close detail")
	if err := boundedProbeClose(time.Second, func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("bounded close error = %v, want %v", err, want)
	}
	if err := boundedProbeClose(time.Second, func() error { return nil }); err != nil {
		t.Fatalf("bounded successful close = %v", err)
	}
}

func TestProbeOutcomePreservesPrimaryFailure(t *testing.T) {
	tests := []struct {
		name           string
		openErr        error
		flowCloseErr   error
		clientCloseErr error
		wantResult     string
		wantReason     string
	}{
		{
			name:           "transport reason wins over cleanup",
			openErr:        fmt.Errorf("transport credential: %w", io.ErrUnexpectedEOF),
			flowCloseErr:   context.DeadlineExceeded,
			clientCloseErr: errors.New("client close failed"),
			wantResult:     probeTransportFailed,
			wantReason:     "Flow setup failed: unexpected end of stream",
		},
		{
			name:           "setup rejection wins over cleanup",
			openErr:        nw3wire.SetupError{Result: nw3wire.SetupDialFailed},
			flowCloseErr:   context.DeadlineExceeded,
			clientCloseErr: context.DeadlineExceeded,
			wantResult:     "DIAL_FAILED",
		},
		{
			name:           "flow close timeout wins over client failure",
			flowCloseErr:   context.DeadlineExceeded,
			clientCloseErr: errors.New("client close failed"),
			wantResult:     probeCleanupFailed,
			wantReason:     "Flow close timed out",
		},
		{
			name:           "client close timeout turns OK into cleanup failure",
			clientCloseErr: context.DeadlineExceeded,
			wantResult:     probeCleanupFailed,
			wantReason:     "Client close timed out",
		},
		{
			name:       "success",
			wantResult: probeOK,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, reason := probeOutcome(tt.openErr, tt.flowCloseErr, tt.clientCloseErr, false)
			if result != tt.wantResult || reason != tt.wantReason {
				t.Fatalf("outcome = (%q, %q), want (%q, %q)", result, reason, tt.wantResult, tt.wantReason)
			}
			assertNoProbeSecrets(t, reason)
		})
	}
}

func TestProbeInitializationReasonRedactsLocalCAErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "CA path",
			err: fmt.Errorf("client TLS policy initialization failed: system root loading failed: %w",
				&os.PathError{Op: "open", Path: "/private/ca/root.pem", Err: os.ErrPermission}),
			want: "client TLS policy initialization failed: system CA loading failed",
		},
		{
			name: "missing roots",
			err:  errors.New("client TLS policy initialization failed: no system trust roots available"),
			want: "client TLS policy initialization failed: no system CA trust roots available",
		},
		{
			name: "unknown local error",
			err:  fmt.Errorf("open /private/key.pem: %w", os.ErrPermission),
			want: "Connection failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := probeInitializationReason(tt.err)
			if got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
			assertNoProbeSecrets(t, got)
			if strings.Contains(got, "/private/") {
				t.Fatalf("reason %q contains a local path", got)
			}
		})
	}
}

func TestProbeReasonsNeverContainRawErrorOrForgedRows(t *testing.T) {
	errorsToCheck := []error{
		errors.New("0123456789abcdef0123456789abcdef user:password https://user:password@portal.example\n Reason  forged"),
		&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED), Addr: &net.TCPAddr{}},
		fmt.Errorf("certificate pin mismatch: %w", wire.ErrCertificatePinMismatch),
		&quic.TransportError{Remote: true, ErrorCode: quic.ProtocolViolation, ErrorMessage: "server certificate pin mismatch\n Reason  forged"},
		&quic.ApplicationError{Remote: true, ErrorCode: 42, ErrorMessage: "0123456789abcdef0123456789abcdef"},
	}
	for i, err := range errorsToCheck {
		for _, quicRoute := range []bool{false, true} {
			for _, reason := range []string{probeFailureReason(err, quicRoute), cleanupFailureReason(err, quicRoute)} {
				if strings.ContainsAny(reason, "\r\n") {
					t.Fatalf("case %d quic=%v: reason contains a line break: %q", i, quicRoute, reason)
				}
				for _, forbidden := range []string{
					"0123456789abcdef0123456789abcdef", "password", "https://",
					"Reason  forged", "pin mismatch", "portal.example",
				} {
					if strings.Contains(reason, forbidden) {
						t.Fatalf("case %d quic=%v: reason %q contains %q", i, quicRoute, reason, forbidden)
					}
				}
			}
		}
	}
}

func TestProbeRouteSelection(t *testing.T) {
	cfg := nw3Config{}
	if got := routeForProbe(cfg); got != "TLS" {
		t.Fatalf("default route = %q, want TLS", got)
	}
	cfg.endpoint.udp = &carrierEndpoint{port: 443}
	if got := routeForProbe(cfg); got != "QUIC" {
		t.Fatalf("UDP-only route = %q, want QUIC", got)
	}
	cfg.endpoint.tcp = &carrierEndpoint{port: 443}
	if got := routeForProbe(cfg); got != "TLS" {
		t.Fatalf("dual route = %q, want TLS", got)
	}
}

func TestProbePanelShowsRouteOnlyForOK(t *testing.T) {
	cfg := nw3Config{}
	cfg.endpoint.udp = &carrierEndpoint{port: 443}
	target, err := parseProbeTarget("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		result string
		route  string
	}{
		{result: probeOK, route: "QUIC"},
		{result: probeTransportFailed, route: "—"},
		{result: probeCleanupFailed, route: "—"},
		{result: "DIAL_FAILED", route: "—"},
		{result: "FLOW_LIMIT", route: "—"},
	}
	for _, tt := range tests {
		t.Run(tt.result, func(t *testing.T) {
			panel := renderNW3ProbePanel(cfg, target, tt.result, 12*time.Millisecond, "")
			if !strings.Contains(panel, "Route  "+tt.route) {
				t.Fatalf("panel does not contain Route %q:\n%s", tt.route, panel)
			}
		})
	}
}

func assertNoProbeSecrets(t *testing.T, reason string) {
	t.Helper()
	for _, forbidden := range []string{
		"0123456789abcdef0123456789abcdef", "socks-password-do-not-print",
		"user:", "portal.example", "secret", "credential", "forged", "injected",
	} {
		if strings.Contains(reason, forbidden) {
			t.Fatalf("reason %q contains sensitive value %q", reason, forbidden)
		}
	}
	if strings.ContainsAny(reason, "\r\n") {
		t.Fatalf("reason %q contains a line break", reason)
	}
}
