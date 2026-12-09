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
	"math/big"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/dgram"
	"github.com/ohmycggk/nowhere-go/qio"
	"github.com/ohmycggk/nowhere-go/wire"
)

func TestOpenTLSWholeSetupTimeout(t *testing.T) {
	cert := vectorTimeoutCertificate(t)
	creds, err := wire.NewCredentials(vectorTestConfig(wire.UDPSocket).SharedKey)
	if err != nil {
		t.Fatal(err)
	}
	local, remote := net.Pipe()
	defer remote.Close()
	flowRead := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		conn := tls.Server(remote, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{wire.ALPN}})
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
		if _, _, ok, err := wire.ReadFlowRequestWithMode(conn, wire.UDPSocket); err != nil || !ok {
			serverDone <- errors.New("server read invalid FlowStart")
			return
		}
		close(flowRead)
		_, _ = io.Copy(io.Discard, conn)
		serverDone <- conn.Close()
	}()

	cfg := vectorTestConfig(wire.UDPSocket)
	dialBudget := make(chan time.Duration, 1)
	cfg.DialTCP = func(ctx context.Context, _ string) (net.Conn, error) {
		deadline, _ := ctx.Deadline()
		dialBudget <- time.Until(deadline)
		return local, nil
	}
	client, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client.rt.FlowSetupTimeout = 200 * time.Millisecond
	target, _ := wire.NewIPTarget(netip.MustParseAddr("127.0.0.1"), 80)
	start := time.Now()
	if conn, err := client.OpenTCP(context.Background(), target); err == nil {
		_ = conn.Close()
		t.Fatal("OpenTCP succeeded while Portal withheld READY")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("whole-open timeout took %v", elapsed)
	}
	select {
	case <-flowRead:
	case <-time.After(time.Second):
		t.Fatal("Portal did not receive FlowStart before timeout")
	}
	select {
	case budget := <-dialBudget:
		if budget <= 0 || budget > client.rt.FlowSetupTimeout+100*time.Millisecond {
			t.Fatalf("dial budget = %v, setup timeout = %v", budget, client.rt.FlowSetupTimeout)
		}
	default:
		t.Fatal("DialTCP did not receive the setup deadline")
	}
	select {
	case <-serverDone:
	case <-time.After(time.Second):
		t.Fatal("TLS server did not observe client close")
	}
}

func TestOpenQUICSetupTimeoutAndCancellationRollbackRoute(t *testing.T) {
	for _, tc := range []struct {
		name         string
		cancel       bool
		setupTimeout time.Duration
	}{
		{name: "setup timeout", setupTimeout: 150 * time.Millisecond},
		{name: "caller cancellation", cancel: true, setupTimeout: 5 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, remote := net.Pipe()
			defer remote.Close()
			qconn := &vectorUDPConn{max: 1200, in: make(chan []byte, 1)}
			qconn.openStream = func(context.Context) (qio.Stream, error) {
				return &vectorUDPStream{Conn: local, id: 4}, nil
			}
			router := dgram.NewRouter(qconn, 0)
			client, err := New(vectorQUICTestConfig(wire.UDPSocket))
			if err != nil {
				t.Fatal(err)
			}
			client.quic = qconn
			client.router = router
			client.used0 = true
			client.rt.FlowSetupTimeout = tc.setupTimeout
			flowRead := make(chan struct{})
			serverDone := make(chan error, 1)
			go func() {
				if _, _, ok, err := wire.ReadFlowRequestWithMode(remote, wire.UDPSocket); err != nil || !ok {
					serverDone <- errors.New("server read invalid FlowStart")
					return
				}
				close(flowRead)
				_, _ = io.Copy(io.Discard, remote)
				serverDone <- nil
			}()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			start := time.Now()
			done := make(chan error, 1)
			go func() {
				_, err := client.OpenUDP(ctx)
				done <- err
			}()
			select {
			case <-flowRead:
			case <-time.After(time.Second):
				t.Fatal("Portal did not receive FlowStart")
			}
			if tc.cancel {
				cancel()
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("OpenUDP succeeded without READY")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("OpenUDP did not unblock on setup cancellation")
			}
			if elapsed := time.Since(start); tc.cancel && elapsed > time.Second {
				t.Fatalf("caller cancellation took %v", elapsed)
			}
			if got := reflect.ValueOf(router).Elem().FieldByName("tab").Len(); got != 0 {
				t.Fatalf("registered routes after rollback = %d, want 0", got)
			}
			select {
			case <-serverDone:
			case <-time.After(time.Second):
				t.Fatal("QUIC server did not observe stream close")
			}
		})
	}
}

func vectorTimeoutCertificate(t *testing.T) tls.Certificate {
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
