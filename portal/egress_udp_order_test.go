package portal

import (
	"bytes"
	"context"
	"net"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/dgram"
	"github.com/ohmycggk/nowhere-go/qio"
	nwruntime "github.com/ohmycggk/nowhere-go/runtime"
	"github.com/ohmycggk/nowhere-go/wire"
)

type udpOrderStream struct {
	bytes.Buffer
	request bytes.Buffer
	id      uint64
	writes  atomic.Int32
	closes  atomic.Int32
	onWrite func()
}

func (s *udpOrderStream) Write(p []byte) (int, error) {
	s.writes.Add(1)
	if s.onWrite != nil {
		s.onWrite()
	}
	return s.request.Write(p)
}

func (s *udpOrderStream) ID() uint64                       { return s.id }
func (s *udpOrderStream) Close() error                     { s.closes.Add(1); return nil }
func (s *udpOrderStream) CloseWrite() error                { return nil }
func (s *udpOrderStream) SetDeadline(time.Time) error      { return nil }
func (s *udpOrderStream) SetReadDeadline(time.Time) error  { return nil }
func (s *udpOrderStream) SetWriteDeadline(time.Time) error { return nil }

type udpOrderConn struct {
	relayQIOConn
	stream qio.Stream
}

func (c *udpOrderConn) OpenStream(context.Context) (qio.Stream, error) {
	return c.stream, nil
}

type udpOrderNetConn struct {
	net.Conn
	onWrite func()
}

func (c *udpOrderNetConn) Write(p []byte) (int, error) {
	if c.onWrite != nil {
		c.onWrite()
	}
	return c.Conn.Write(p)
}

type udpOrderWriter struct {
	dst     interface{ Write([]byte) (int, error) }
	onWrite func()
}

func (w *udpOrderWriter) Write(p []byte) (int, error) {
	if w.onWrite != nil {
		w.onWrite()
	}
	return w.dst.Write(p)
}

func udpRouteRegistered(router *dgram.Router, id uint32) bool {
	tab := reflect.ValueOf(router).Elem().FieldByName("tab")
	return tab.MapIndex(reflect.ValueOf(id)).IsValid()
}

func udpRouteCount(router *dgram.Router) int {
	return reflect.ValueOf(router).Elem().FieldByName("tab").Len()
}

func runUDPSetup(t *testing.T, srv *Server, vectorRouter *dgram.Router) wire.SetupResult {
	t.Helper()
	local, remote := net.Pipe()
	defer remote.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.serveViaEgress(context.Background(), wire.FlowUDP, wire.Target{}, &pipe{Reader: local, write: local, closer: local}, vectorRouter, 0)
	}()
	_ = remote.SetReadDeadline(time.Now().Add(time.Second))
	res, err := wire.ReadSetupResult(remote)
	if err != nil {
		t.Fatalf("read setup result: %v", err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("serveViaEgress did not return")
	}
	return res
}

func TestServeViaEgressQUICUDPMissingDatagramsFailsBeforeRequest(t *testing.T) {
	stream := &udpOrderStream{id: uint64(wire.MaxFlowID)<<2 + 1}
	conn := &udpOrderConn{relayQIOConn: relayQIOConn{max: 0}, stream: stream}
	router := dgram.NewRouter(conn, 0)
	slot := &egressSlot{conn: conn, router: router, dead: make(chan struct{})}
	defer slot.close()
	reg := newRegistry(8)
	reg.push(slot)
	srv := &Server{
		egress:  true,
		reg:     reg,
		udpMode: wire.UDPSocket,
		rt:      nwruntime.Settings{FlowSetupTimeout: time.Second},
	}

	if res := runUDPSetup(t, srv, nil); res != wire.SetupInternalError {
		t.Fatalf("setup result = %v, want %v", res, wire.SetupInternalError)
	}
	if got := stream.writes.Load(); got != 0 {
		t.Fatalf("FlowStart writes = %d, want 0", got)
	}
	if got := stream.closes.Load(); got == 0 {
		t.Fatal("Egress stream was not closed")
	}
	if got := udpRouteCount(router); got != 0 {
		t.Fatalf("registered Egress routes = %d, want 0", got)
	}
	if slot.draining {
		t.Fatal("missing DATAGRAM support drained the registration")
	}
	claimed, isTLS, ok := reg.claim(context.Background(), time.Now().Add(time.Second))
	if !ok || isTLS || claimed != slot {
		t.Fatalf("claim after DATAGRAM failure = %p TLS=%v ok=%v; want original slot", claimed, isTLS, ok)
	}
}

func TestServeViaEgressQUICUDPExhaustionDrainsBeforeRequest(t *testing.T) {
	stream := &udpOrderStream{id: uint64(wire.MaxFlowID)<<2 + 1}
	conn := &udpOrderConn{relayQIOConn: relayQIOConn{max: 1200}, stream: stream}
	router := dgram.NewRouter(conn, 0)
	slot := &egressSlot{conn: conn, router: router, dead: make(chan struct{}), drained: make(chan struct{})}
	defer slot.close()
	other := &egressSlot{dead: make(chan struct{})}
	defer other.close()
	reg := newRegistry(8)
	reg.push(slot)
	reg.push(other)
	srv := &Server{
		egress:  true,
		reg:     reg,
		udpMode: wire.UDPSocket,
		rt:      nwruntime.Settings{FlowSetupTimeout: time.Second},
	}

	if res := runUDPSetup(t, srv, nil); res != wire.SetupFlowLimit {
		t.Fatalf("setup result = %v, want %v", res, wire.SetupFlowLimit)
	}
	if got := stream.writes.Load(); got != 0 {
		t.Fatalf("FlowStart writes = %d, want 0", got)
	}
	if got := stream.closes.Load(); got == 0 {
		t.Fatal("Egress stream was not closed")
	}
	if got := udpRouteCount(router); got != 0 {
		t.Fatalf("registered Egress routes = %d, want 0", got)
	}
	if !slot.draining {
		t.Fatal("exhausted registration was not drained")
	}
	claimed, isTLS, ok := reg.claim(context.Background(), time.Now().Add(time.Second))
	if !ok || isTLS || claimed != other {
		t.Fatalf("claim after exhaustion = %p TLS=%v ok=%v; want other slot", claimed, isTLS, ok)
	}
}

func TestServeViaEgressQUICUDPRegistersBeforeRequestAndRollsBack(t *testing.T) {
	stream := &udpOrderStream{id: 5}
	conn := &udpOrderConn{relayQIOConn: relayQIOConn{max: 1200}, stream: stream}
	router := dgram.NewRouter(conn, 0)
	eid, err := wire.UDPFlowID(stream.id, true)
	if err != nil {
		t.Fatal(err)
	}
	routeSeen := false
	stream.onWrite = func() { routeSeen = udpRouteRegistered(router, eid) }
	slot := &egressSlot{conn: conn, router: router, dead: make(chan struct{})}
	defer slot.close()
	reg := newRegistry(8)
	reg.push(slot)
	srv := &Server{
		egress:  true,
		reg:     reg,
		udpMode: wire.UDPSocket,
		rt:      nwruntime.Settings{FlowSetupTimeout: time.Second},
	}

	// The scripted Egress returns EOF instead of READY. Setup must fail, but the
	// route must already have existed when FlowStart was written and be rolled
	// back when setup exits.
	if res := runUDPSetup(t, srv, nil); res != wire.SetupDialFailed {
		t.Fatalf("setup result = %v, want %v", res, wire.SetupDialFailed)
	}
	if !routeSeen {
		t.Fatal("Egress route was not registered before FlowStart write")
	}
	if got := stream.writes.Load(); got != 1 {
		t.Fatalf("FlowStart writes = %d, want 1", got)
	}
	if got := stream.request.Bytes(); !bytes.Equal(got, []byte{byte(wire.FlowUDP)}) {
		t.Fatalf("FlowStart = %x, want %x", got, []byte{byte(wire.FlowUDP)})
	}
	if got := udpRouteCount(router); got != 0 {
		t.Fatalf("registered Egress routes after rollback = %d, want 0", got)
	}
}

func TestServeViaEgressTLSUDPDoesNotRegisterQUICFlow(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	router := dgram.NewRouter(&relayQIOConn{max: 1200}, 0)
	routeSeen := true
	conn := &udpOrderNetConn{Conn: local, onWrite: func() {
		routeSeen = udpRouteRegistered(router, 1)
	}}
	slot := &egressSlot{tls: true, tlsConn: conn, router: router, dead: make(chan struct{})}
	defer slot.close()
	reg := newRegistry(8)
	reg.push(slot)
	srv := &Server{
		egress:  true,
		reg:     reg,
		udpMode: wire.UDPSocket,
		rt:      nwruntime.Settings{FlowSetupTimeout: time.Second},
	}
	clientLocal, clientRemote := net.Pipe()
	defer clientRemote.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.serveViaEgress(context.Background(), wire.FlowUDP, wire.Target{}, &pipe{Reader: clientLocal, write: clientLocal, closer: clientLocal}, nil, 0)
	}()

	_ = remote.SetReadDeadline(time.Now().Add(time.Second))
	kind, _, ok, err := wire.ReadFlowRequestWithMode(remote, wire.UDPSocket)
	if err != nil || !ok || kind != wire.FlowUDP {
		t.Fatalf("FlowStart = %v ok=%v err=%v; want UDP", kind, ok, err)
	}
	if err := wire.WriteSetupResult(remote, wire.SetupDialFailed); err != nil {
		t.Fatal(err)
	}
	_ = clientRemote.SetReadDeadline(time.Now().Add(time.Second))
	if res, err := wire.ReadSetupResult(clientRemote); err != nil || res != wire.SetupDialFailed {
		t.Fatalf("setup result = %v, %v; want %v", res, err, wire.SetupDialFailed)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("serveViaEgress did not return")
	}
	if routeSeen {
		t.Fatal("TLS Egress registered a QUIC flow before FlowStart")
	}
	if got := udpRouteCount(router); got != 0 {
		t.Fatalf("registered QUIC routes for TLS Egress = %d, want 0", got)
	}
}

func TestServeViaEgressRegistersVectorFlowBeforeReady(t *testing.T) {
	stream := &udpOrderStream{id: 1}
	stream.Buffer.WriteByte(byte(wire.SetupReady))
	conn := &udpOrderConn{relayQIOConn: relayQIOConn{max: 1200}, stream: stream}
	egressRouter := dgram.NewRouter(conn, 0)
	slot := &egressSlot{conn: conn, router: egressRouter, dead: make(chan struct{})}
	defer slot.close()
	reg := newRegistry(8)
	reg.push(slot)
	srv := &Server{
		egress:  true,
		reg:     reg,
		udpMode: wire.UDPSocket,
		rt:      nwruntime.Settings{FlowSetupTimeout: time.Second},
	}
	vectorRouter := dgram.NewRouter(&relayQIOConn{max: 1200}, 0)
	vid, err := wire.UDPFlowID(0, false)
	if err != nil {
		t.Fatal(err)
	}
	clientLocal, clientRemote := net.Pipe()
	defer clientRemote.Close()
	routeSeen := false
	writer := &udpOrderWriter{dst: clientLocal, onWrite: func() {
		routeSeen = udpRouteRegistered(vectorRouter, vid)
	}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.serveViaEgress(context.Background(), wire.FlowUDP, wire.Target{}, &pipe{Reader: clientLocal, write: writer, closer: clientLocal}, vectorRouter, 0)
	}()

	_ = clientRemote.SetReadDeadline(time.Now().Add(time.Second))
	if res, err := wire.ReadSetupResult(clientRemote); err != nil || res != wire.SetupReady {
		t.Fatalf("setup result = %v, %v; want %v", res, err, wire.SetupReady)
	}
	if !routeSeen {
		t.Fatal("Vector route was not registered before READY")
	}
	_ = clientRemote.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("serveViaEgress did not return after Vector control close")
	}
	if got := udpRouteCount(vectorRouter); got != 0 {
		t.Fatalf("registered Vector routes after exit = %d, want 0", got)
	}
	if got := udpRouteCount(egressRouter); got != 0 {
		t.Fatalf("registered Egress routes after exit = %d, want 0", got)
	}
}
