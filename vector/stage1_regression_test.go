package vector

import (
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/dgram"
	"github.com/ohmycggk/nowhere-go/qio"
	"github.com/ohmycggk/nowhere-go/runtime"
	"github.com/ohmycggk/nowhere-go/wire"
)

func stage1Inventory(t *testing.T, count int) (*ember, func() []net.Conn) {
	t.Helper()
	var mu sync.Mutex
	var peers []net.Conn
	e := newEmber(runtime.Settings{FlowSetupTimeout: emberTestLimit, HandshakeTimeout: time.Hour}, func(context.Context) (net.Conn, error) {
		local, remote := net.Pipe()
		mu.Lock()
		peers = append(peers, remote)
		mu.Unlock()
		return local, nil
	})
	peersOf := func() []net.Conn {
		mu.Lock()
		defer mu.Unlock()
		return append([]net.Conn(nil), peers...)
	}
	t.Cleanup(func() {
		e.close(time.Now())
		mu.Lock()
		for _, peer := range peers {
			_ = peer.Close()
		}
		mu.Unlock()
	})
	for i := 0; i < count; i++ {
		e.updateCredit(0)
		e.refill()
		waitEmber(t, func() bool { return emberReadyCount(e) == i+1 })
	}
	return e, peersOf
}

func stage1AssertClosed(t *testing.T, peer net.Conn) {
	t.Helper()
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if n, err := peer.Read(b[:]); n != 0 || err == nil {
		t.Fatalf("invalidated peer read = %d, %v; want closed", n, err)
	}
}

func stage1AssertEcho(t *testing.T, local, peer net.Conn) {
	t.Helper()
	_ = local.SetDeadline(time.Now().Add(time.Second))
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	writeDone := make(chan error, 1)
	go func() {
		_, err := peer.Write([]byte("ping"))
		writeDone <- err
	}()
	got := make([]byte, 4)
	if _, err := io.ReadFull(local, got); err != nil || string(got) != "ping" {
		t.Fatalf("preserved standby upload = %q, %v", got, err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = local.Write([]byte("pong"))
	}()
	got = make([]byte, 4)
	if _, err := io.ReadFull(peer, got); err != nil || string(got) != "pong" {
		t.Fatalf("preserved standby download = %q, %v", got, err)
	}
}

func TestEmberInvalidateClosesOnlyOlderWithoutArrayAliasing(t *testing.T) {
	for _, cutoff := range []uint64{1, 2} {
		t.Run(string(rune('0'+cutoff)), func(t *testing.T) {
			e, peersOf := stage1Inventory(t, 3)
			peers := peersOf()
			e.invalidate(cutoff)
			if got := emberReadyCount(e); got != int(3-cutoff) {
				t.Fatalf("ready after invalidate(%d) = %d, want %d", cutoff, got, 3-cutoff)
			}
			for i := uint64(0); i < 3; i++ {
				if i < cutoff {
					stage1AssertClosed(t, peers[i])
				}
			}
			for i := uint64(cutoff); i < 3; i++ {
				conn, _, _, ok := e.claim()
				if !ok {
					t.Fatalf("new standby %d was not claimable", i+1)
				}
				stage1AssertEcho(t, conn, peers[i])
				_ = conn.Close()
			}
			if _, _, _, ok := e.claim(); ok {
				t.Fatal("invalidate retained an older standby")
			}
		})
	}
}

func TestEmberClaimReturnsClaimTimePublicationWatermark(t *testing.T) {
	e, peersOf := stage1Inventory(t, 3)
	peers := peersOf()
	conn, claimPub, _, ok := e.claim()
	if !ok {
		t.Fatal("initial claim failed")
	}
	if claimPub != 3 {
		t.Fatalf("claim publication = %d, want watermark 3", claimPub)
	}
	_ = conn.Close()

	// Publish a fourth standby only after the claim watermark was captured.
	e.mu.Lock()
	e.state.credit = 3
	e.mu.Unlock()
	e.refill()
	waitEmber(t, func() bool { return emberReadyCount(e) == 3 })
	peers = peersOf()
	e.invalidate(claimPub)
	if got := emberReadyCount(e); got != 1 {
		t.Fatalf("ready after claim-time invalidation = %d, want 1", got)
	}
	for i := 1; i < 3; i++ {
		stage1AssertClosed(t, peers[i])
	}
	later, _, _, ok := e.claim()
	if !ok {
		t.Fatal("post-claim publication was lost")
	}
	stage1AssertEcho(t, later, peers[3])
	_ = later.Close()
}

func TestEmberClaimSkipsConcurrentlyRetiredHead(t *testing.T) {
	e, peersOf := stage1Inventory(t, 2)
	peers := peersOf()
	e.mu.Lock()
	retired := e.state.ready[0]
	// Model retirement winning after pop selection but before finishClaim:
	// done is already closed while the entry still occupies the queue head.
	retired.doneOnce.Do(func() { close(retired.done) })
	e.mu.Unlock()
	conn, _, _, ok := e.claim()
	if !ok {
		t.Fatal("claim did not skip retired head for healthy standby")
	}
	stage1AssertEcho(t, conn, peers[1])
	_ = conn.Close()
	_ = peers[0].Close()
}

func TestEmberStandbyExpiredOnEntryRetiresImmediately(t *testing.T) {
	local, peer := net.Pipe()
	defer peer.Close()
	observed := newEmberObservedConn(local, false)
	e := newEmber(runtime.Settings{}, nil)
	defer e.close(time.Now())
	pub := &emberReady{expiresAt: time.Now().Add(-time.Second), conn: observed, done: make(chan struct{}), readDone: make(chan error, 1)}
	done := make(chan struct{})
	go func() {
		e.standby(pub)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("already-expired standby blocked forever")
	}
	stage1AssertClosed(t, peer)
}

func TestEmberRefillDoesNotCountRetiringReservationsAgainstTarget(t *testing.T) {
	var calls atomic.Int32
	e := newEmber(runtime.Settings{FlowSetupTimeout: emberTestLimit, HandshakeTimeout: time.Hour}, func(context.Context) (net.Conn, error) {
		calls.Add(1)
		local, remote := net.Pipe()
		t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
		return local, nil
	})
	defer e.close(time.Now())
	e.mu.Lock()
	// Two retiring tasks still hold active slots, leaving two ready peers for
	// a target of four. They must not suppress two replacements.
	e.state.active = 4
	for i := 0; i < 2; i++ {
		local, remote := net.Pipe()
		t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
		e.state.ready = append(e.state.ready, &emberReady{publication: uint64(i + 1), expiresAt: time.Now().Add(time.Hour), conn: local})
		_ = remote
	}
	e.state.credit = 4
	e.mu.Unlock()
	e.refill()
	waitEmber(t, func() bool { return calls.Load() == 2 })
}

func TestEmberClientInvalidSetupResultDoesNotInvalidateStandbys(t *testing.T) {
	h := newEmberClientHarness(t)
	e := h.client.ember
	var mu sync.Mutex
	var peers []net.Conn
	e.prepare = func(context.Context) (net.Conn, error) {
		local, remote := net.Pipe()
		mu.Lock()
		peers = append(peers, remote)
		mu.Unlock()
		return local, nil
	}
	defer func() {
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
	e.mu.Lock()
	e.state.cooldownUntil = time.Now().Add(time.Hour)
	e.mu.Unlock()
	result := make(chan error, 1)
	go func() {
		_, err := h.client.OpenUDP(context.Background())
		result <- err
	}()
	mu.Lock()
	peer := peers[0]
	mu.Unlock()
	_ = peer.SetDeadline(time.Now().Add(emberTestLimit))
	if kind, _, _, err := wire.ReadFlowRequestWithMode(peer, wire.UDPSocket); err != nil || kind != wire.FlowUDP {
		t.Fatalf("FlowRequest = %v, %v", kind, err)
	}
	if _, err := peer.Write([]byte{255}); err != nil {
		t.Fatal(err)
	}
	err := <-result
	var readErr *SetupReadError
	if !errors.As(err, &readErr) || !errors.Is(err, wire.ErrInvalidSetupResult) {
		t.Fatalf("invalid setup error = %v", err)
	}
	if err.Error() != "nw3: invalid setup result" {
		t.Fatalf("error text changed: %q", err.Error())
	}
	conn, _, _, ok := e.claim()
	if !ok {
		t.Fatal("protocol parse error invalidated a healthy standby")
	}
	stage1AssertEcho(t, conn, peers[1])
	_ = conn.Close()
}

func TestQUICDrainAndDropCloseInterruptsWait(t *testing.T) {
	conn := newQUICSessionTestConn()
	client := newQUICSessionTestClient(t, conn)
	sess := &quicSession{conn: conn, cancel: func() {}, streams: make(map[uint64]qio.Stream)}
	done := make(chan struct{})
	go func() {
		client.drainAndDrop(sess, time.Hour)
		close(done)
	}()
	waitEmber(t, func() bool {
		client.mu.Lock()
		defer client.mu.Unlock()
		return client.quicSess == nil
	})
	client.cancelLife()
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("Client.Close did not interrupt drain wait")
	}
	quicSessionTestClosed(t, conn)
}

func TestFinishTLSAcceptsNonTLSConn(t *testing.T) {
	client := newQUICSessionTestClient(t, newQUICSessionTestConn())
	local, peer := net.Pipe()
	defer peer.Close()
	conn, err := client.finishTLS(local, wire.FlowTCP, wire.UDPSocket, wire.SetupReady)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = local.SetDeadline(time.Now().Add(time.Second))
	go func() { _, _ = peer.Write([]byte{42}) }()
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil || b[0] != 42 {
		t.Fatalf("finished conn read = %v, %v", b, err)
	}
}

func TestQUICUDPExhaustionDoesNotWriteFlowRequest(t *testing.T) {
	conn := newQUICSessionTestConn()
	client := newQUICSessionTestClient(t, conn)
	conn.streamMu.Lock()
	conn.nextID = uint64(wire.MaxFlowID+1) * 4
	conn.streamMu.Unlock()
	client.rt.ShutdownTimeout = time.Hour
	// Use an already-established session: the cold authentication stream must
	// remain stream 0, so exercise exhaustion on a later business stream.
	client.quic = conn
	client.quicSess = &quicSession{conn: conn, router: dgram.NewRouter(conn, 0), streams: make(map[uint64]qio.Stream)}
	client.router = client.quicSess.router
	result := make(chan error, 1)
	go func() {
		_, err := client.OpenUDP(context.Background())
		result <- err
	}()
	server := quicSessionTestOpened(t, conn)
	if err := <-result; err == nil || !strings.Contains(err.Error(), "exhausted") {
		t.Fatalf("exhaustion error = %v", err)
	}
	if got := server.writes.Load(); got != 0 {
		t.Fatalf("exhausted stream wrote %d frames, want no FlowRequest", got)
	}
	client.mu.Lock()
	router := client.router
	client.mu.Unlock()
	if router != nil && reflect.ValueOf(router).Elem().FieldByName("tab").Len() != 0 {
		t.Fatal("exhausted stream installed a UDP route")
	}
}
