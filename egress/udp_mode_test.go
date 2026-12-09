package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/dgram"
	"github.com/ohmycggk/nowhere-go/morph"
	nwruntime "github.com/ohmycggk/nowhere-go/runtime"
	"github.com/ohmycggk/nowhere-go/wire"
)

type egressReadyWriter struct {
	dst     io.Writer
	started chan struct{}
	release chan struct{}
	once    sync.Once
	err     error
}

func (w *egressReadyWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.started) })
	<-w.release
	if w.err != nil {
		return 0, w.err
	}
	return w.dst.Write(p)
}

func TestServeOneSocketDispatchEarlyRouteAndRollback(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "ready"
		if fail {
			name = "ready write failure"
		}
		t.Run(name, func(t *testing.T) {
			rt, err := nwruntime.Load(testServiceKey, false)
			if err != nil {
				t.Fatal(err)
			}
			peer := newBlockingUDPPeer()
			upstream := &stubUpstream{udpPeer: peer}
			qconn := &stubQIOConn{max: 1200, in: make(chan []byte, 1)}
			router := dgram.NewRouter(qconn, 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go router.Run(ctx)
			s := newSession(Config{SharedKey: testServiceKey, Upstream: upstream}, nil, rt)
			local, remote := net.Pipe()
			defer remote.Close()
			writer := &egressReadyWriter{dst: local, started: make(chan struct{}), release: make(chan struct{})}
			if fail {
				writer.err = errors.New("ready write failed")
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.serveOne(ctx, &pipe{Reader: local, write: writer, closer: local}, router, wire.FlowUDP, wire.Target{}, 1, true)
			}()
			select {
			case <-writer.started:
			case <-time.After(time.Second):
				t.Fatal("Egress did not attempt READY")
			}
			if got := upstream.openUDPCalls.Load(); got != 1 {
				t.Fatalf("OpenUDP calls = %d, want 1", got)
			}
			if got := upstream.dialUDPCalls.Load(); got != 0 {
				t.Fatalf("DialUDP calls = %d, want 0 in socket mode", got)
			}
			if !fail {
				frames, _ := wire.EncodePacket(1, 1, []byte("early"), 1200)
				for _, frame := range frames {
					qconn.in <- frame
				}
			}
			close(writer.release)
			if fail {
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("serveOne hung after READY write failure")
				}
				if got := reflect.ValueOf(router).Elem().FieldByName("tab").Len(); got != 0 {
					t.Fatalf("routes after rollback = %d, want 0", got)
				}
				return
			}
			if res, err := wire.ReadSetupResult(remote); err != nil || res != wire.SetupReady {
				t.Fatalf("ReadSetupResult = %v, %v", res, err)
			}
			select {
			case got := <-peer.writes:
				if string(got) != "early" {
					t.Fatalf("peer got %q, want early", got)
				}
			case <-time.After(time.Second):
				t.Fatal("datagram sent before READY was lost")
			}
			_ = remote.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("serveOne did not finish")
			}
		})
	}
}

func TestServeOneTargetModeUsesDialUDPAndRetainsTarget(t *testing.T) {
	rt, err := nwruntime.Load(testServiceKey, false)
	if err != nil {
		t.Fatal(err)
	}
	peer := newBlockingUDPPeer()
	upstream := &stubUpstream{udpPeer: peer}
	s := newSession(Config{SharedKey: testServiceKey, Upstream: upstream, UDPMode: wire.UDPTarget}, nil, rt)
	target, _ := wire.NewIPTarget(netip.MustParseAddr("192.0.2.2"), 5353)
	local, remote := net.Pipe()
	defer remote.Close()
	writer := &egressReadyWriter{dst: local, started: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serveOne(context.Background(), &pipe{Reader: local, write: writer, closer: local}, nil, wire.FlowUDP, target, 1, true)
	}()
	select {
	case <-writer.started:
	case <-time.After(time.Second):
		t.Fatal("Egress did not attempt READY")
	}
	if got := upstream.openUDPCalls.Load(); got != 0 {
		t.Fatalf("OpenUDP calls = %d, want 0 in target mode", got)
	}
	if got := upstream.dialUDPCalls.Load(); got != 1 {
		t.Fatalf("DialUDP calls = %d, want 1", got)
	}
	if upstream.lastTarget != target {
		t.Fatalf("DialUDP target = %v, want %v", upstream.lastTarget, target)
	}
	close(writer.release)
	if res, err := wire.ReadSetupResult(remote); err != nil || res != wire.SetupReady {
		t.Fatalf("ReadSetupResult = %v, %v", res, err)
	}
	_ = remote.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("serveOne did not finish")
	}
}

func TestRunRejectsInvalidUDPMode(t *testing.T) {
	err := Run(context.Background(), Config{
		SharedKey:   testServiceKey,
		MorphCipher: morph.CipherChaCha,
		MorphGrade:  morph.GradeFull,
		UDPMode:     wire.UDPMode(7),
		Upstream:    &stubUpstream{},
		TLS:         &tls.Config{InsecureSkipVerify: true},
		DialTCP: func(context.Context, string) (net.Conn, error) {
			return nil, errors.New("unused dial")
		},
	})
	if err == nil || err.Error() != "udp must be socket or target" {
		t.Fatalf("Run invalid UDPMode error = %v", err)
	}
}
