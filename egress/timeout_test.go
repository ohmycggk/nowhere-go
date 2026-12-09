package egress

import (
	"bytes"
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
	"math/big"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/qio"
	nwruntime "github.com/ohmycggk/nowhere-go/runtime"
	"github.com/ohmycggk/nowhere-go/wire"
)

func TestTLSRegistrationTimeoutIncludesRegistrationRead(t *testing.T) {
	cert := egressTimeoutCertificate(t)
	creds, err := wire.NewCredentials(testServiceKey)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := nwruntime.Load(testServiceKey, false)
	if err != nil {
		t.Fatal(err)
	}
	rt.HandshakeTimeout = 250 * time.Millisecond
	rt.ServiceCooldown = time.Millisecond
	local, remote := net.Pipe()
	defer remote.Close()
	authRead := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		conn := tls.Server(remote, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{wire.ALPN},
		})
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if err := conn.Handshake(); err != nil {
			serverDone <- err
			return
		}
		exp, err := exportTLS(conn.ConnectionState())
		if err != nil {
			serverDone <- err
			return
		}
		if _, err := wire.ReadAuthFrame(conn, creds, wire.AuthTLS, exp); err != nil {
			serverDone <- err
			return
		}
		close(authRead)
		_, _ = io.Copy(io.Discard, conn)
		serverDone <- conn.Close()
	}()

	s := newSession(Config{
		SharedKey:  testServiceKey,
		PortalAddr: "unused",
		TLS: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         "nowhere",
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			NextProtos:         []string{wire.ALPN},
		},
		DialTCP:     func(context.Context, string) (net.Conn, error) { return local, nil },
		Upstream:    &stubUpstream{},
		MorphCipher: 0,
		MorphGrade:  0,
	}, creds, rt)
	done := make(chan int, 1)
	go func() { done <- s.tlsOnce(context.Background()) }()
	select {
	case replacements := <-done:
		if replacements != 0 {
			t.Fatalf("tlsOnce replacements = %d, want 0", replacements)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TLS registration read did not honor HandshakeTimeout")
	}
	select {
	case <-authRead:
	default:
		t.Fatal("TLS auth frame was not written before registration timeout")
	}
	select {
	case <-serverDone:
	case <-time.After(time.Second):
		t.Fatal("TLS server did not observe client close")
	}
}

type registrationQIOStream struct {
	mu            sync.Mutex
	written       bytes.Buffer
	readDeadline  time.Time
	writeDeadline time.Time
	changed       chan struct{}
	done          chan struct{}
	closeOnce     sync.Once
}

func newRegistrationQIOStream() *registrationQIOStream {
	return &registrationQIOStream{changed: make(chan struct{}), done: make(chan struct{})}
}

func (s *registrationQIOStream) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		deadline := s.readDeadline
		changed := s.changed
		done := s.done
		s.mu.Unlock()
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return 0, os.ErrDeadlineExceeded
		}
		var timer *time.Timer
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			timer = time.NewTimer(time.Until(deadline))
			timeout = timer.C
		}
		select {
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
		case <-done:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		case <-timeout:
		}
	}
}

func (s *registrationQIOStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.written.Write(p)
}
func (s *registrationQIOStream) CloseWrite() error { return nil }
func (s *registrationQIOStream) Close() error {
	s.closeOnce.Do(func() { close(s.done) })
	return nil
}
func (s *registrationQIOStream) ID() uint64 { return 0 }
func (s *registrationQIOStream) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.writeDeadline = t
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
	return nil
}
func (s *registrationQIOStream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
	return nil
}
func (s *registrationQIOStream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.writeDeadline = t
	s.mu.Unlock()
	return nil
}
func (s *registrationQIOStream) writtenBytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.written.Bytes()...)
}

type registrationQIOConn struct {
	stream *registrationQIOStream
}

func (c *registrationQIOConn) TLSVersion() uint16        { return 0x0304 }
func (c *registrationQIOConn) ALPN() string              { return wire.ALPN }
func (c *registrationQIOConn) Exporter() ([]byte, error) { return make([]byte, wire.ExporterLen), nil }
func (c *registrationQIOConn) AcceptStream(ctx context.Context) (qio.Stream, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.stream.done:
		return nil, net.ErrClosed
	}
}
func (c *registrationQIOConn) OpenStream(context.Context) (qio.Stream, error) {
	return c.stream, nil
}
func (c *registrationQIOConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (c *registrationQIOConn) SendDatagram([]byte) error           { return nil }
func (c *registrationQIOConn) MaxDatagramSize() int                { return 0 }
func (c *registrationQIOConn) CloseWithError(uint64, string) error { return c.stream.Close() }
func (c *registrationQIOConn) Context() context.Context            { return context.Background() }
func (c *registrationQIOConn) RemoteAddr() net.Addr                { return nil }

func TestQUICRegistrationTimeoutIncludesRegistrationRead(t *testing.T) {
	rt, err := nwruntime.Load(testServiceKey, false)
	if err != nil {
		t.Fatal(err)
	}
	rt.HandshakeTimeout = 150 * time.Millisecond
	creds, err := wire.NewCredentials(testServiceKey)
	if err != nil {
		t.Fatal(err)
	}
	stream := newRegistrationQIOStream()
	defer stream.Close()
	conn := &registrationQIOConn{stream: stream}
	s := newSession(Config{
		SharedKey: testServiceKey,
		DialQUIC:  func(context.Context) (qio.Conn, error) { return conn, nil },
		Upstream:  &stubUpstream{},
	}, creds, rt)
	done := make(chan error, 1)
	go func() { done <- s.quicOnce(context.Background()) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("QUIC registration succeeded without a result")
		}
	case <-time.After(time.Second):
		t.Fatal("QUIC registration read did not honor regCtx deadline")
	}
	role, err := wire.ReadAuthFrame(bytes.NewReader(stream.writtenBytes()), creds, wire.AuthQUIC, wire.Exporter{})
	if err != nil || role != wire.RoleEgress {
		t.Fatalf("registration auth = %v, %v; want Egress", role, err)
	}
}

type readDeadlineStream struct {
	*stubQIOStream
	mu           sync.Mutex
	readDeadline time.Time
	setCount     atomic.Int32
}

func (s *readDeadlineStream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.mu.Unlock()
	s.setCount.Add(1)
	return s.stubQIOStream.SetReadDeadline(t)
}
func (s *readDeadlineStream) currentReadDeadline() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readDeadline
}

type flowStartUpstream struct {
	*stubUpstream
	onDial func()
}

func (u *flowStartUpstream) DialTCP(ctx context.Context, target wire.Target) (net.Conn, error) {
	u.onDial()
	return nil, errors.New("dial failed")
}

func TestServeStreamFlowStartTimeoutAndDeadlineClear(t *testing.T) {
	rt, err := nwruntime.Load(testServiceKey, false)
	if err != nil {
		t.Fatal(err)
	}
	rt.FlowSetupTimeout = 100 * time.Millisecond
	rt.TCPDialTimeout = time.Second

	t.Run("missing FlowStart times out", func(t *testing.T) {
		local, remote := net.Pipe()
		defer remote.Close()
		st := &stubQIOStream{Conn: local, id: 1}
		s := newSession(Config{SharedKey: testServiceKey, Upstream: &stubUpstream{}}, nil, rt)
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.serveStream(context.Background(), nil, st, true)
		}()
		start := time.Now()
		if res, err := wire.ReadSetupResult(remote); err != nil || res != wire.SetupInvalidRequest {
			t.Fatalf("setup result = %v, %v; want INVALID_REQUEST", res, err)
		}
		if elapsed := time.Since(start); elapsed < 50*time.Millisecond || elapsed > time.Second {
			t.Fatalf("FlowStart timeout elapsed = %v", elapsed)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("serveStream did not finish after FlowStart timeout")
		}
	})

	t.Run("deadline cleared before serveOne", func(t *testing.T) {
		local, remote := net.Pipe()
		defer remote.Close()
		st := &readDeadlineStream{stubQIOStream: &stubQIOStream{Conn: local, id: 1}}
		observed := make(chan time.Time, 1)
		upstream := &flowStartUpstream{stubUpstream: &stubUpstream{}, onDial: func() {
			observed <- st.currentReadDeadline()
		}}
		s := newSession(Config{SharedKey: testServiceKey, Upstream: upstream}, nil, rt)
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.serveStream(context.Background(), nil, st, true)
		}()
		target, _ := wire.NewIPTarget(netip.MustParseAddr("127.0.0.1"), 80)
		if err := wire.WriteFlowRequest(remote, wire.FlowTCP, target); err != nil {
			t.Fatal(err)
		}
		if res, err := wire.ReadSetupResult(remote); err != nil || res != wire.SetupDialFailed {
			t.Fatalf("setup result = %v, %v; want DIAL_FAILED", res, err)
		}
		select {
		case deadline := <-observed:
			if !deadline.IsZero() {
				t.Fatalf("serveOne saw FlowStart read deadline %v", deadline)
			}
		default:
			t.Fatal("upstream dial was not called")
		}
		if got := st.setCount.Load(); got < 2 {
			t.Fatalf("SetReadDeadline calls = %d, want set and clear", got)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("serveStream did not finish")
		}
	})
}

func egressTimeoutCertificate(t *testing.T) tls.Certificate {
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
