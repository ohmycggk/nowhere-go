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
	"time"

	"github.com/ohmycggk/nowhere-go/nw2/wire"
	"github.com/ohmycggk/nowhere-go/vector"
	nw3wire "github.com/ohmycggk/nowhere-go/wire"
	"github.com/quic-go/quic-go"
)

func runProbeNW3(rawURL, rawTarget string) error {
	cfg, err := parseNW3(rawURL, false)
	if err != nil {
		return err
	}
	if cfg.kind != nw3Vector {
		return fmt.Errorf("probe requires a vector:// URL")
	}
	target, err := parseProbeTarget(rawTarget)
	if err != nil {
		return err
	}
	nt, err := toNW3Target(target)
	if err != nil {
		return err
	}
	rt, err := loadNW3(cfg)
	if err != nil {
		reason := probeInitializationReason(err)
		fmt.Println(renderNW3ProbePanel(cfg, target, probeTransportFailed, 0, reason))
		return errProbeFailed
	}
	client, err := newNW3VectorWithEmber(context.Background(), cfg, false)
	if err != nil {
		reason := probeInitializationReason(err)
		fmt.Println(renderNW3ProbePanel(cfg, target, probeTransportFailed, 0, reason))
		return errProbeFailed
	}
	ctx, cancel := context.WithTimeout(context.Background(), rt.FlowSetupTimeout)
	defer cancel()
	start := time.Now()
	conn, openErr := client.OpenTCP(ctx, nt)
	elapsed := time.Since(start)
	var flowCloseErr, clientCloseErr error
	if conn != nil {
		flowCloseErr = closeProbeFlow(conn, rt.ShutdownTimeout)
	}
	// Always release the client, including rejected setups and transport
	// failures. Cleanup only replaces a successful result; transport reasons
	// remain primary and Setup rejections keep their own result.
	clientCloseErr = closeProbeClient(client, rt.ShutdownTimeout)
	result, reason := probeOutcome(openErr, flowCloseErr, clientCloseErr, routeForProbe(cfg) == "QUIC")
	fmt.Println(renderNW3ProbePanel(cfg, target, result, elapsed, reason))
	if result == probeOK {
		return nil
	}
	return errProbeFailed
}

func probeOutcome(openErr, flowCloseErr, clientCloseErr error, quicRoute bool) (string, string) {
	if openErr != nil {
		var setup nw3wire.SetupError
		if errors.As(openErr, &setup) {
			return strings.ToUpper(strings.ReplaceAll(setup.Result.Error(), " ", "_")), ""
		}
		return probeTransportFailed, probeFailureReason(openErr, quicRoute)
	}
	if flowCloseErr != nil {
		return probeCleanupFailed, cleanupFailureReason(flowCloseErr, quicRoute)
	}
	if clientCloseErr != nil {
		return probeCleanupFailed, clientCleanupFailureReason(clientCloseErr, quicRoute)
	}
	return probeOK, ""
}

func renderNW3ProbePanel(cfg nw3Config, target wire.Target, result string, elapsed time.Duration, reason string) string {
	route := "—"
	if result == probeOK {
		route = routeForProbe(cfg)
	}
	rows := [][2]string{
		{"Result", result},
		{"Portal", canonicalEndpoint(cfg.endpoint)},
		{"Target", targetAddr(target)},
		{"Route", route},
		{"Setup", formatProbeDuration(elapsed)},
	}
	if reason != "" {
		rows = append(rows, [2]string{"Reason", reason})
	}
	return renderPanel("NOWHERE PROBE", rows)
}

func closeProbeFlow(conn net.Conn, timeout time.Duration) error {
	return boundedProbeClose(timeout, func() error {
		writeErr := closeConnWrite(conn)
		closeErr := conn.Close()
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	})
}

func closeProbeClient(client interface{ Close() error }, timeout time.Duration) error {
	return boundedProbeClose(timeout, client.Close)
}

// boundedProbeClose bounds a potentially blocking library close. The result
// channel is buffered so a late close can finish without leaking its sender.
func boundedProbeClose(timeout time.Duration, closeFn func() error) error {
	result := make(chan error, 1)
	go func() { result <- closeFn() }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-result:
		return err
	case <-timer.C:
		return context.DeadlineExceeded
	}
}

func routeForProbe(cfg nw3Config) string {
	if cfg.endpoint.hasUDP() && !cfg.endpoint.hasTCP() {
		return "QUIC"
	}
	return "TLS"
}

// probeFailureReason maps errors to a fixed allowlist of diagnostic phrases.
// It never copies an error's text: remote QUIC reasons, URLs, certificates,
// credentials and local paths can all contain sensitive values.
func probeFailureReason(err error, quicRoute bool) string {
	var setupErr *vector.SetupReadError
	if errors.As(err, &setupErr) {
		if detail := probeConnectionDetail(setupErr.Err, quicRoute, false); detail != "" {
			return "Failed to read setup result: " + detail
		}
		return "Failed to read setup result"
	}
	if stage, detail := probeErrorDetail(err, quicRoute, true); stage != "" {
		if detail != "" {
			return stage + ": " + detail
		}
		return stage
	}
	if detail := probeConnectionDetail(err, quicRoute, true); detail != "" {
		return detail
	}
	if probeIsTimeout(err) {
		return "Flow setup timed out"
	}
	return "Connection failed"
}

func cleanupFailureReason(err error, quicRoute bool) string {
	if probeIsTimeout(err) {
		return "Flow close timed out"
	}
	if detail := probeConnectionDetail(err, quicRoute, true); detail != "" {
		return "Flow close failed: " + detail
	}
	return "Flow close failed"
}

func clientCleanupFailureReason(err error, quicRoute bool) string {
	if probeIsTimeout(err) {
		return "Client close timed out"
	}
	if detail := probeConnectionDetail(err, quicRoute, false); detail != "" {
		return "Client close failed: " + detail
	}
	return "Client close failed"
}

func probeInitializationReason(err error) string {
	switch {
	case probeErrorChainHasPrefix(err, "client TLS policy initialization failed: system root loading failed:"):
		return "client TLS policy initialization failed: system CA loading failed"
	case probeErrorChainMatch(err, "client TLS policy initialization failed: no system trust roots available"):
		return "client TLS policy initialization failed: no system CA trust roots available"
	case probeErrorChainMatch(err, "client TLS policy initialization failed: invalid system root"):
		return "client TLS policy initialization failed: invalid system CA certificate"
	case probeErrorChainMatch(err, "client TLS policy initialization failed: invalid TLS server name"):
		return "client TLS policy initialization failed: invalid TLS server name"
	case errors.Is(err, wire.ErrInvalidCertificatePin):
		return "client TLS policy initialization failed: invalid certificate pin"
	default:
		return "Connection failed"
	}
}

func probeErrorDetail(err error, quicRoute, setup bool) (string, string) {
	if err == nil {
		return "", ""
	}
	if errors.Is(err, context.Canceled) {
		return "Flow setup cancelled", ""
	}
	if errors.Is(err, wire.ErrCertificatePinMismatch) {
		return "TLS/Morph handshake failed", "server certificate fingerprint mismatch"
	}
	var certErr *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var invalidCert x509.CertificateInvalidError
	if errors.As(err, &certErr) || errors.As(err, &unknownAuthority) || errors.As(err, &hostnameErr) || errors.As(err, &invalidCert) {
		return "TLS/Morph handshake failed", "certificate validation failed"
	}
	if probeErrorChainMatch(err, "nw3: TLS handshake rejected", "nw3: QUIC handshake rejected") {
		return "Portal did not negotiate nw3 ALPN", ""
	}
	if probeErrorChainMatch(err, "nw3: invalid setup result") {
		return "Invalid setup result", ""
	}
	var tlsHeader tls.RecordHeaderError
	var tlsHeaderPtr *tls.RecordHeaderError
	if errors.As(err, &tlsHeader) || errors.As(err, &tlsHeaderPtr) {
		return "TLS/Morph handshake failed", "TLS protocol error"
	}
	// TLS alerts are plain errors in crypto/tls. The fixed prefix is safe to
	// classify, but the remote suffix is never copied into the diagnostic.
	switch {
	case probeErrorChainMatch(err, "remote error: tls: no application protocol"):
		return "Portal did not negotiate nw3 ALPN", ""
	case probeErrorChainHasPrefix(err, "remote error: tls:"):
		return "TLS/Morph handshake failed", "peer sent a TLS alert"
	}
	var quicHandshake *quic.HandshakeTimeoutError
	var quicIdle *quic.IdleTimeoutError
	var transportErr *quic.TransportError
	var appErr *quic.ApplicationError
	var streamErr *quic.StreamError
	var versionErr *quic.VersionNegotiationError
	var resetErr *quic.StatelessResetError
	if quicRoute {
		switch {
		case errors.As(err, &quicHandshake):
			return "QUIC handshake timed out", ""
		case errors.As(err, &quicIdle):
			return "QUIC connection timed out", ""
		case errors.As(err, &transportErr):
			if transportErr.ErrorCode == 0x100+120 { // TLS 1.3 no_application_protocol alert.
				return "Portal did not negotiate nw3 ALPN", ""
			}
			if transportErr.ErrorMessage == "unexpected error: server certificate pin mismatch" {
				return "server certificate fingerprint mismatch", ""
			}
			if strings.HasPrefix(transportErr.ErrorMessage, "invalid peer certificate: ") {
				return "certificate validation failed", ""
			}
			return "QUIC connection failed", "QUIC transport error"
		case errors.As(err, &streamErr):
			return "QUIC stream failed", ""
		case errors.As(err, &appErr):
			return "QUIC connection closed", ""
		case errors.As(err, &versionErr):
			return "QUIC handshake failed", "protocol version negotiation failed"
		case errors.As(err, &resetErr):
			return "QUIC connection reset", ""
		}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return "Portal DNS resolution timed out", ""
		}
		if dnsErr.IsNotFound || errors.Is(err, os.ErrNotExist) {
			return "No usable Portal address", ""
		}
		return "DNS resolution failed", ""
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" {
			return "Portal dial timed out", ""
		}
		if (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded)) && !errors.As(err, &opErr) {
			return "Flow setup timed out", ""
		}
		if quicRoute {
			return "Flow setup timed out", ""
		}
		return "TLS/Morph handshake timed out", ""
	}
	if !setup {
		return "", ""
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return "Flow setup failed", "unexpected end of stream"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		if detail := probeConnectionDetail(err, quicRoute, setup); detail != "" {
			return "Portal dial failed", detail
		}
		return "Portal dial failed", ""
	}
	if probeErrorChainMatch(err, "nw3: authentication stream was not stream 0",
		"nw3: session draining", "nw3: portal does not support UDP DATAGRAMs", "flow protocol failed") {
		return "Flow protocol failed", ""
	}
	if probeErrorChainMatch(err, "nw3: short exporter") {
		return "TLS/Morph handshake failed", "TLS exporter failed"
	}
	return "", ""
}

func probeConnectionDetail(err error, quicRoute, setup bool) string {
	if err == nil {
		return ""
	}
	// Prefer certificate details over the wrapping I/O error.
	var certErr *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostnameErr x509.HostnameError
	var invalidCert x509.CertificateInvalidError
	if errors.As(err, &certErr) || errors.As(err, &unknownAuthority) || errors.As(err, &hostnameErr) || errors.As(err, &invalidCert) {
		return "certificate validation failed"
	}
	if errors.Is(err, wire.ErrCertificatePinMismatch) {
		return "server certificate fingerprint mismatch"
	}
	if probeErrorChainMatch(err, "nw3: invalid setup result") {
		return "invalid setup result"
	}
	if probeErrorChainMatch(err, "remote error: tls: no application protocol") {
		return "Portal did not negotiate nw3 ALPN"
	}
	if probeErrorChainHasPrefix(err, "remote error: tls:") {
		return "peer sent a TLS alert"
	}
	var tlsHeader tls.RecordHeaderError
	var tlsHeaderPtr *tls.RecordHeaderError
	if errors.As(err, &tlsHeader) || errors.As(err, &tlsHeaderPtr) {
		return "TLS protocol error"
	}
	var transportErr *quic.TransportError
	var appErr *quic.ApplicationError
	var streamErr *quic.StreamError
	var versionErr *quic.VersionNegotiationError
	var resetErr *quic.StatelessResetError
	var quicIdle *quic.IdleTimeoutError
	var quicHandshake *quic.HandshakeTimeoutError
	if quicRoute {
		switch {
		case errors.As(err, &transportErr):
			return "QUIC transport error"
		case errors.As(err, &streamErr):
			return "QUIC stream failed"
		case errors.As(err, &appErr):
			return "QUIC connection closed"
		case errors.As(err, &versionErr):
			return "protocol version negotiation failed"
		case errors.As(err, &resetErr):
			return "QUIC connection reset"
		case errors.As(err, &quicIdle):
			return "QUIC connection timed out"
		case errors.As(err, &quicHandshake):
			return "QUIC handshake timed out"
		}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return "DNS resolution timed out"
		}
		if dnsErr.IsNotFound || errors.Is(err, os.ErrNotExist) {
			return "endpoint not found"
		}
		return "DNS resolution failed"
	}
	switch {
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected end of stream"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "operation timed out"
	case errors.Is(err, context.Canceled):
		return "operation cancelled"
	case errors.Is(err, os.ErrPermission):
		return "permission denied"
	case errors.Is(err, os.ErrNotExist):
		return "endpoint not found"
	case errors.Is(err, net.ErrClosed):
		return "connection closed"
	case errors.Is(err, io.ErrClosedPipe):
		return "connection closed"
	}
	var syscallErr *os.SyscallError
	if errors.As(err, &syscallErr) {
		switch {
		case errors.Is(syscallErr.Err, os.ErrPermission):
			return "permission denied"
		case errors.Is(syscallErr.Err, os.ErrNotExist):
			return "endpoint not found"
		}
	}
	// Connection refused/reset are syscall.Errno values. errors.Is on the
	// sentinels is portable across platforms that expose these constants.
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "connection refused"
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return "connection reset"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "operation timed out"
	}
	return ""
}

func probeIsTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func probeErrorChainMatch(err error, messages ...string) bool {
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		for _, message := range messages {
			if cause.Error() == message {
				return true
			}
		}
	}
	return false
}

func probeErrorChainHasPrefix(err error, prefix string) bool {
	for cause := err; cause != nil; cause = errors.Unwrap(cause) {
		if strings.HasPrefix(cause.Error(), prefix) {
			return true
		}
	}
	return false
}

// targetAddr is defined for nw2 targets. Keep this alias so the probe file
// references wire only when the nw2 target type is required.
var _ = wire.SetupResultReady
