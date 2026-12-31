package vector

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/runtime"
	"github.com/ohmycggk/nowhere-go/wire"
)

func TestEmberClaimRetirementDoesNotSendOnClosedRequest(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	e := newEmber(runtime.Settings{FlowSetupTimeout: time.Second, HandshakeTimeout: time.Second}, func(context.Context) (net.Conn, error) {
		return local, nil
	})
	defer e.close(time.Now().Add(time.Second))
	e.updateCredit(0)
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == 1 })
	e.mu.Lock()
	pub := e.state.ready[0]
	e.state.ready = nil
	e.mu.Unlock()
	// EOF wins after claim removed the publication. The real standby owns
	// retirement and stops receiving requests before it signals done.
	_ = remote.Close()
	select {
	case <-pub.done:
	case <-time.After(time.Second):
		t.Fatal("standby did not retire after EOF")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if conn, _, _, ok := e.finishClaim(pub, 0); ok || conn != nil {
			t.Errorf("retired publication was claimed: conn=%v ok=%v", conn, ok)
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("claim remained blocked after publication retirement")
	}
}

func TestEmberCancelledHandoffClosesStandbyInsteadOfLeaking(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	observed := newEmberObservedConn(local, false)
	e := newEmber(runtime.Settings{FlowSetupTimeout: time.Second, HandshakeTimeout: time.Second}, func(context.Context) (net.Conn, error) {
		return observed, nil
	})
	defer e.close(time.Now().Add(time.Second))
	e.updateCredit(0)
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == 1 })
	e.mu.Lock()
	pub := e.state.ready[0]
	e.mu.Unlock()
	transfer := make(chan net.Conn)
	pub.request <- transfer
	// The standby owns the request and is joining its speculative read. Cancel
	// before any claimant receives the connection; handoff must unblock.
	e.cancel()
	select {
	case <-pub.done:
	case <-time.After(time.Second):
		t.Fatal("cancelled handoff left standby blocked")
	}
	select {
	case <-observed.done:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("cancelled handoff did not promptly close the standby socket")
	}
}

func TestEmberCloseWithExpiredDeadlineReturnsAndReclaims(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	e := newEmber(runtime.Settings{FlowSetupTimeout: time.Second, HandshakeTimeout: time.Second}, func(ctx context.Context) (net.Conn, error) {
		close(started)
		<-release // deliberately ignore cancellation until the test releases it
		return nil, ctx.Err()
	})
	e.updateCredit(0)
	e.refill()
	<-started
	done := make(chan struct{})
	go func() {
		e.close(time.Now().Add(-time.Second))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("close with an expired deadline blocked")
	}
	close(release)
	reclaimed := make(chan struct{})
	go func() {
		e.wg.Wait()
		close(reclaimed)
	}()
	select {
	case <-reclaimed:
	case <-time.After(time.Second):
		t.Fatal("prepare goroutine was not reclaimed after release")
	}
}

func TestEmberClientCloseWinsOverLateSetupReady(t *testing.T) {
	h := newEmberClientHarness(t)
	if err := emberClientPrime(t, h); err != nil {
		t.Fatal(err)
	}
	standby := h.next(t)
	h.waitAuthed(t, standby)
	waitEmber(t, func() bool { return emberReadyCount(h.client.ember) == 1 })
	result := make(chan error, 1)
	go func() {
		_, err := h.client.OpenTCP(context.Background(), emberTestTarget(t))
		result <- err
	}()
	h.request(t, standby)
	if err := h.client.Close(); err != nil {
		t.Fatal(err)
	}
	standby.reply <- wire.SetupReady
	select {
	case err := <-result:
		if !errors.Is(err, errClientClosed) {
			t.Fatalf("OpenTCP after Close = %v, want errClientClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("OpenTCP did not unblock after Client.Close")
	}
}

func TestEmberCloseHardClosesRealTLSWhenPeerStopsReading(t *testing.T) {
	creds, err := wire.NewCredentials("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	cert := emberTestCertificate(t)
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()
	authRead := make(chan error, 1)
	release := make(chan struct{})
	go func() {
		server := tls.Server(serverRaw, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{wire.ALPN}})
		if err := server.Handshake(); err != nil {
			authRead <- err
			return
		}
		exp, err := emberExporter(server.ConnectionState())
		if err == nil {
			_, err = wire.ReadAuthFrame(server, creds, wire.AuthTLS, exp)
		}
		authRead <- err
		<-release // deliberately never read close_notify
	}()
	e := newEmber(runtime.Settings{FlowSetupTimeout: time.Second, HandshakeTimeout: time.Hour}, func(ctx context.Context) (net.Conn, error) {
		conn := tls.Client(clientRaw, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{wire.ALPN}})
		if err := conn.HandshakeContext(ctx); err != nil {
			hardCloseConn(conn)
			return nil, err
		}
		exp, err := emberExporter(conn.ConnectionState())
		if err != nil {
			hardCloseConn(conn)
			return nil, err
		}
		if err := wire.WriteAuthFrame(conn, creds, wire.RoleVector, wire.AuthTLS, exp); err != nil {
			hardCloseConn(conn)
			return nil, err
		}
		return conn, nil
	})
	e.updateCredit(0)
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == 1 })
	if err := <-authRead; err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	e.close(time.Now().Add(500 * time.Millisecond))
	elapsed := time.Since(start)
	close(release)
	if elapsed > 300*time.Millisecond {
		t.Fatalf("hard close waited for TLS close_notify: %v", elapsed)
	}
}
