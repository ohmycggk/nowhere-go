package vector

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/dgram"
	"github.com/ohmycggk/nowhere-go/morph"
	"github.com/ohmycggk/nowhere-go/qio"
	"github.com/ohmycggk/nowhere-go/wire"
)

type vectorUDPConn struct {
	max        int
	in         chan []byte
	sent       chan []byte
	sendErr    error
	openStream func(context.Context) (qio.Stream, error)
}

func (c *vectorUDPConn) TLSVersion() uint16        { return 0x0304 }
func (c *vectorUDPConn) ALPN() string              { return wire.ALPN }
func (c *vectorUDPConn) Exporter() ([]byte, error) { return make([]byte, 32), nil }
func (c *vectorUDPConn) AcceptStream(context.Context) (qio.Stream, error) {
	return nil, errors.New("unused")
}
func (c *vectorUDPConn) OpenStream(ctx context.Context) (qio.Stream, error) {
	if c.openStream == nil {
		return nil, errors.New("unused")
	}
	return c.openStream(ctx)
}
func (c *vectorUDPConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case b, ok := <-c.in:
		if !ok {
			return nil, io.EOF
		}
		return b, nil
	}
}
func (c *vectorUDPConn) SendDatagram(b []byte) error {
	if c.sendErr != nil {
		return c.sendErr
	}
	if c.sent != nil {
		c.sent <- append([]byte(nil), b...)
	}
	return nil
}
func (c *vectorUDPConn) MaxDatagramSize() int                { return c.max }
func (c *vectorUDPConn) CloseWithError(uint64, string) error { return nil }
func (c *vectorUDPConn) Context() context.Context            { return context.Background() }
func (c *vectorUDPConn) RemoteAddr() net.Addr                { return nil }

type vectorUDPStream struct {
	net.Conn
	id uint64
}

func (s *vectorUDPStream) ID() uint64        { return s.id }
func (s *vectorUDPStream) CloseWrite() error { return s.Conn.Close() }
func (s *vectorUDPStream) Close() error      { return s.Conn.Close() }

func vectorTestConfig(mode wire.UDPMode) Config {
	return Config{
		SharedKey:   "0123456789abcdef0123456789abcdef",
		MorphCipher: morph.CipherChaCha,
		MorphGrade:  morph.GradeFull,
		UDPMode:     mode,
		TLS:         &tls.Config{InsecureSkipVerify: true},
		DialTCP: func(context.Context, string) (net.Conn, error) {
			return nil, errors.New("unused dial")
		},
	}
}

func TestUDPModeValidationAndAPIMismatch(t *testing.T) {
	var dials atomic.Int32
	cfg := vectorTestConfig(wire.UDPSocket)
	cfg.DialTCP = func(context.Context, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("unused dial")
	}
	cfg.UDPMode = wire.UDPMode(9)
	if _, err := New(cfg); err == nil || err.Error() != "udp must be socket or target" {
		t.Fatalf("New invalid mode error = %v", err)
	}

	socket, err := New(vectorTestConfig(wire.UDPSocket))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := socket.OpenUDPTarget(context.Background(), wire.Target{}); err == nil {
		t.Fatal("socket client accepted OpenUDPTarget")
	}

	target, err := New(vectorTestConfig(wire.UDPTarget))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.OpenUDP(context.Background()); err == nil {
		t.Fatal("target client accepted OpenUDP")
	}
	if dials.Load() != 0 {
		t.Fatalf("mode mismatch dialed %d times", dials.Load())
	}
}

func vectorQUICTestConfig(mode wire.UDPMode) Config {
	cfg := vectorTestConfig(mode)
	cfg.DialTCP = nil
	cfg.DialQUIC = func(context.Context) (qio.Conn, error) {
		return nil, errors.New("unused QUIC dial")
	}
	return cfg
}

func vectorAddressedPacket(payload []byte) []byte {
	target, _ := wire.NewIPTarget(netip.MustParseAddr("127.0.0.1"), 53)
	body, _ := wire.AppendTarget(nil, target)
	return append(body, payload...)
}

func TestSocketUDPConnValidationAndSendPolicy(t *testing.T) {
	qconn := &vectorUDPConn{max: 1200, sent: make(chan []byte, 8)}
	router := dgram.NewRouter(qconn, 0)
	flow := router.Register(7)
	pc := &udpConn{
		PacketConn: &dgram.PacketConn{Router: router, Flow: flow, Done: make(chan struct{})},
		socket:     true,
	}

	invalid := []byte{1, 0}
	if sent, err := pc.WritePacket(invalid); sent || err != nil {
		t.Fatalf("invalid WritePacket = %v, %v", sent, err)
	}
	if n, err := pc.Write(invalid); n != len(invalid) || err != nil {
		t.Fatalf("invalid Write = %d, %v", n, err)
	}
	oversize := make([]byte, wire.MaxUDPPacket+1)
	if sent, err := pc.WritePacket(oversize); sent || err != nil {
		t.Fatalf("oversize WritePacket = %v, %v", sent, err)
	}
	if n, err := pc.Write(oversize); n != len(oversize) || err != nil {
		t.Fatalf("oversize Write = %d, %v", n, err)
	}
	if got := len(qconn.sent); got != 0 {
		t.Fatalf("invalid writes emitted %d datagrams", got)
	}

	body := vectorAddressedPacket([]byte("valid"))
	if sent, err := pc.WritePacket(body); !sent || err != nil {
		t.Fatalf("valid WritePacket = %v, %v", sent, err)
	}
	if got := len(qconn.sent); got != 1 {
		t.Fatalf("valid write emitted %d datagrams, want 1", got)
	}

	qconn.max = 13 // one byte of fragment capacity; this body needs >255 fragments
	fragmentLimited := vectorAddressedPacket(bytes.Repeat([]byte("x"), 300))
	if sent, err := pc.WritePacket(fragmentLimited); sent || err != nil {
		t.Fatalf("fragment-limited WritePacket = %v, %v", sent, err)
	}
	if n, err := pc.Write(fragmentLimited); n != len(fragmentLimited) || err != nil {
		t.Fatalf("fragment-limited Write = %d, %v", n, err)
	}
	if got := len(qconn.sent); got != 1 {
		t.Fatalf("fragment-limited write emitted %d extra datagrams", got-1)
	}

	for _, max := range []int{3, 12} {
		qconn.max = max
		noCapacity := vectorAddressedPacket([]byte("xx"))
		if sent, err := pc.WritePacket(noCapacity); sent || err != nil {
			t.Fatalf("max=%d WritePacket = %v, %v; want false, nil", max, sent, err)
		}
		if n, err := pc.Write(noCapacity); n != len(noCapacity) || err != nil {
			t.Fatalf("max=%d Write = %d, %v; want %d, nil", max, n, err, len(noCapacity))
		}
		if got := len(qconn.sent); got != 1 {
			t.Fatalf("max=%d write emitted %d extra datagrams", max, got-1)
		}
	}

	qconn.max = 1200
	transportErr := errors.New("transport failed")
	qconn.sendErr = transportErr
	if sent, err := pc.WritePacket(body); sent || !errors.Is(err, transportErr) {
		t.Fatalf("transport failure WritePacket = %v, %v", sent, err)
	}
	if n, err := pc.Write(body); n != 0 || !errors.Is(err, transportErr) {
		t.Fatalf("transport failure Write = %d, %v", n, err)
	}
}

func TestSocketUDPConnReadDropsInvalidAndTargetKeepsBarePayload(t *testing.T) {
	qconn := &vectorUDPConn{max: 1200}
	router := dgram.NewRouter(qconn, 0)
	flow := router.Register(9)
	pc := &udpConn{
		PacketConn: &dgram.PacketConn{Router: router, Flow: flow, Done: make(chan struct{})},
		socket:     true,
	}
	body := vectorAddressedPacket([]byte("ok"))
	flow.C <- []byte{1, 0}
	flow.C <- body
	buf := make([]byte, len(body))
	if n, err := pc.Read(buf); n != len(body) || err != nil || !bytes.Equal(buf, body) {
		t.Fatalf("Read = %d, %v, %x", n, err, buf)
	}

	flow.C <- body
	if _, err := pc.Read(make([]byte, 1)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short Read error = %v, want io.ErrShortBuffer", err)
	}

	bare := &udpConn{
		PacketConn: &dgram.PacketConn{Router: router, Flow: router.Register(10), Done: make(chan struct{})},
		socket:     false,
	}
	bare.Flow.C <- []byte{1, 0}
	if n, err := bare.Read(buf); n != 2 || err != nil || !bytes.Equal(buf[:n], []byte{1, 0}) {
		t.Fatalf("target Read = %d, %v, %x", n, err, buf[:n])
	}
	oversize := make([]byte, wire.MaxUDPPacket+1)
	if sent, err := bare.WritePacket(oversize); sent || !errors.Is(err, wire.ErrDatagramTooLarge) {
		t.Fatalf("target oversize WritePacket = %v, %v", sent, err)
	}
	if n, err := bare.Write(oversize); n != 0 || !errors.Is(err, wire.ErrDatagramTooLarge) {
		t.Fatalf("target oversize Write = %d, %v", n, err)
	}
}

type vectorBufferConn struct {
	reader *bytes.Reader
	writer bytes.Buffer
}

func (c *vectorBufferConn) Read(p []byte) (int, error)       { return c.reader.Read(p) }
func (c *vectorBufferConn) Write(p []byte) (int, error)      { return c.writer.Write(p) }
func (c *vectorBufferConn) Close() error                     { return nil }
func (c *vectorBufferConn) LocalAddr() net.Addr              { return nil }
func (c *vectorBufferConn) RemoteAddr() net.Addr             { return nil }
func (c *vectorBufferConn) SetDeadline(time.Time) error      { return nil }
func (c *vectorBufferConn) SetReadDeadline(time.Time) error  { return nil }
func (c *vectorBufferConn) SetWriteDeadline(time.Time) error { return nil }

func TestSocketUoTConnValidation(t *testing.T) {
	raw := &vectorBufferConn{reader: bytes.NewReader(nil)}
	conn := &uotConn{Conn: raw, socket: true}
	invalid := []byte{1, 0}
	if sent, err := conn.WritePacket(invalid); sent || err != nil {
		t.Fatalf("invalid UoT WritePacket = %v, %v", sent, err)
	}
	if n, err := conn.Write(invalid); n != len(invalid) || err != nil {
		t.Fatalf("invalid UoT Write = %d, %v", n, err)
	}
	oversize := make([]byte, wire.MaxUDPPacket+1)
	if sent, err := conn.WritePacket(oversize); sent || err != nil {
		t.Fatalf("oversize UoT WritePacket = %v, %v", sent, err)
	}
	if raw.writer.Len() != 0 {
		t.Fatal("invalid UoT Write emitted a frame")
	}
	targetConn := &uotConn{Conn: raw}
	if sent, err := targetConn.WritePacket(oversize); sent || !errors.Is(err, wire.ErrDatagramTooLarge) {
		t.Fatalf("target oversize UoT WritePacket = %v, %v", sent, err)
	}
	if n, err := targetConn.Write(oversize); n != 0 || !errors.Is(err, wire.ErrDatagramTooLarge) {
		t.Fatalf("target oversize UoT Write = %d, %v", n, err)
	}

	body := vectorAddressedPacket([]byte("ok"))
	if sent, err := conn.WritePacket(body); !sent || err != nil {
		t.Fatalf("valid UoT WritePacket = %v, %v", sent, err)
	}
	if pkt, err := wire.ReadUoT(&raw.writer); err != nil || !bytes.Equal(pkt, body) {
		t.Fatalf("UoT frame = %x, %v; want %x", pkt, err, body)
	}
	var frames bytes.Buffer
	_ = wire.WriteUoT(&frames, invalid)
	_ = wire.WriteUoT(&frames, body)
	raw.reader = bytes.NewReader(frames.Bytes())
	buf := make([]byte, len(body))
	if n, err := conn.Read(buf); n != len(body) || err != nil || !bytes.Equal(buf, body) {
		t.Fatalf("UoT Read = %d, %v, %x", n, err, buf)
	}
}

func TestUoTConnPacketSizeBoundaries(t *testing.T) {
	tests := []struct {
		name     string
		socket   bool
		size     int
		wantSent bool
		wantErr  error
	}{
		{name: "socket 65534", socket: true, size: wire.MaxUDPPacket - 1, wantSent: true},
		{name: "socket 65535", socket: true, size: wire.MaxUDPPacket, wantSent: true},
		{name: "socket oversize", socket: true, size: wire.MaxUDPPacket + 1},
		{name: "target 65534", size: wire.MaxUDPPacket - 1, wantSent: true},
		{name: "target 65535", size: wire.MaxUDPPacket, wantSent: true},
		{name: "target oversize", size: wire.MaxUDPPacket + 1, wantErr: wire.ErrDatagramTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := &vectorBufferConn{reader: bytes.NewReader(nil)}
			conn := newLimitedPacketConn(&uotConn{Conn: raw, socket: tt.socket}, nil, nil)
			packet := bytes.Repeat([]byte{0x5a}, tt.size)
			if tt.socket {
				prefix := vectorAddressedPacket(nil)
				packet = append(prefix, bytes.Repeat([]byte{0x5a}, tt.size-len(prefix))...)
			}
			sent, err := conn.WritePacket(packet)
			if sent != tt.wantSent || !errors.Is(err, tt.wantErr) {
				t.Fatalf("WritePacket = %v, %v; want %v, %v", sent, err, tt.wantSent, tt.wantErr)
			}
			if tt.wantErr != nil || !tt.wantSent {
				if raw.writer.Len() != 0 {
					t.Fatalf("dropped packet emitted %d bytes", raw.writer.Len())
				}
				n, writeErr := conn.Write(packet)
				if tt.socket {
					if n != len(packet) || writeErr != nil {
						t.Fatalf("socket public Write = %d, %v; want %d, nil", n, writeErr, len(packet))
					}
				} else if n != 0 || !errors.Is(writeErr, tt.wantErr) {
					t.Fatalf("target public Write = %d, %v; want 0, %v", n, writeErr, tt.wantErr)
				}
				return
			}
			if raw.writer.Len() != 2+tt.size {
				t.Fatalf("UoT frame length = %d, want %d", raw.writer.Len(), 2+tt.size)
			}
			got, err := wire.ReadUoT(&raw.writer)
			if err != nil || !bytes.Equal(got, packet) {
				t.Fatalf("UoT boundary round trip = %d bytes, %v; want %d bytes", len(got), err, len(packet))
			}
		})
	}
}

func TestOpenUDPRegistersRouteBeforeReadyAndRollsBack(t *testing.T) {
	for _, tc := range []struct {
		name      string
		ready     bool
		closeOnly bool
	}{
		{name: "ready", ready: true},
		{name: "rejected", ready: false},
		{name: "control closed", ready: false, closeOnly: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, remote := net.Pipe()
			defer remote.Close()
			qconn := &vectorUDPConn{max: 1200, in: make(chan []byte, 1)}
			qconn.openStream = func(context.Context) (qio.Stream, error) {
				return &vectorUDPStream{Conn: local, id: 4}, nil
			}
			router := dgram.NewRouter(qconn, 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go router.Run(ctx)
			client, err := New(vectorQUICTestConfig(wire.UDPSocket))
			if err != nil {
				t.Fatal(err)
			}
			client.quic = qconn
			client.router = router
			client.used0 = true

			portalErr := make(chan error, 1)
			go func() {
				kind, target, ok, err := wire.ReadFlowRequestWithMode(remote, wire.UDPSocket)
				if err != nil || !ok || kind != wire.FlowUDP || target != (wire.Target{}) {
					portalErr <- errors.New("portal read wrong socket request")
					return
				}
				if tc.closeOnly {
					portalErr <- remote.Close()
					return
				}
				if tc.ready {
					// Let the client install its route after writing FlowStart but
					// before it can observe READY.
					time.Sleep(20 * time.Millisecond)
					id, _ := wire.UDPFlowID(4, false)
					frames, _ := wire.EncodePacket(id, 1, vectorAddressedPacket([]byte("early")), 1200)
					for _, frame := range frames {
						qconn.in <- frame
					}
					portalErr <- wire.WriteSetupResult(remote, wire.SetupReady)
					return
				}
				portalErr <- wire.WriteSetupResult(remote, wire.SetupDialFailed)
			}()

			conn, err := client.OpenUDP(context.Background())
			if !tc.ready {
				if err == nil {
					t.Fatal("OpenUDP succeeded after setup failure")
				}
				if got := reflect.ValueOf(router).Elem().FieldByName("tab").Len(); got != 0 {
					t.Fatalf("registered routes after rollback = %d, want 0", got)
				}
				<-portalErr
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := <-portalErr; err != nil {
				t.Fatal(err)
			}
			type readResult struct {
				n   int
				err error
				buf []byte
			}
			readDone := make(chan readResult, 1)
			go func() {
				buf := make([]byte, 128)
				n, err := conn.Read(buf)
				readDone <- readResult{n: n, err: err, buf: append([]byte(nil), buf[:n]...)}
			}()
			select {
			case got := <-readDone:
				want := vectorAddressedPacket([]byte("early"))
				if got.err != nil || !bytes.Equal(got.buf, want) {
					t.Fatalf("early Read = %q, %v; want %q", got.buf, got.err, want)
				}
			case <-time.After(time.Second):
				t.Fatal("datagram sent before READY was lost")
			}
		})
	}
}

func TestOpenUDPTargetRetainsTargetAndBarePayload(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	qconn := &vectorUDPConn{max: 1200, in: make(chan []byte, 1)}
	qconn.openStream = func(context.Context) (qio.Stream, error) {
		return &vectorUDPStream{Conn: local, id: 4}, nil
	}
	router := dgram.NewRouter(qconn, 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go router.Run(ctx)
	client, err := New(vectorQUICTestConfig(wire.UDPTarget))
	if err != nil {
		t.Fatal(err)
	}
	client.quic = qconn
	client.router = router
	client.used0 = true
	target, _ := wire.NewIPTarget(netip.MustParseAddr("192.0.2.1"), 5353)

	portalErr := make(chan error, 1)
	go func() {
		kind, got, ok, err := wire.ReadFlowRequestWithMode(remote, wire.UDPTarget)
		if err != nil || !ok || kind != wire.FlowUDP || got != target {
			portalErr <- errors.New("portal read wrong target request")
			return
		}
		if err := wire.WriteSetupResult(remote, wire.SetupReady); err != nil {
			portalErr <- err
			return
		}
		id, _ := wire.UDPFlowID(4, false)
		frames, _ := wire.EncodePacket(id, 1, []byte("bare"), 1200)
		for _, frame := range frames {
			qconn.in <- frame
		}
		portalErr <- nil
	}()
	conn, err := client.OpenUDPTarget(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := <-portalErr; err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "bare" {
		t.Fatalf("target Read = %q, %v", buf[:n], err)
	}
}
