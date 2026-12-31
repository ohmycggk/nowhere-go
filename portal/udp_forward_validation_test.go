package portal

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/dgram"
	"github.com/ohmycggk/nowhere-go/wire"
)

func addressedPacket(t *testing.T, host string, body []byte) []byte {
	t.Helper()
	target, err := wire.NewDomainTarget(host, 5353)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := wire.AppendTarget(nil, target)
	if err != nil {
		t.Fatal(err)
	}
	return append(packet, body...)
}

func invalidSocketPackets() [][]byte {
	return [][]byte{
		nil,
		{9},
		{1, 127, 0, 0, 1, 0, 0}, // zero port
		{3, 3, 'a', ' ', 'b', 0, 53},
	}
}

func TestRelayUoTPairDropsInvalidVectorPacketsOnly(t *testing.T) {
	leftLocal, leftRemote := net.Pipe()
	rightLocal, rightRemote := net.Pipe()
	defer leftRemote.Close()
	defer rightRemote.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		relayUoTPair(
			&pipe{Reader: leftLocal, write: leftLocal, closer: leftLocal},
			&pipe{Reader: rightLocal, write: rightLocal, closer: rightLocal},
			nil, nil, true, 0,
		)
	}()
	good := addressedPacket(t, "Upstream.test", []byte("payload"))
	for _, bad := range invalidSocketPackets() {
		if err := wire.WriteUoT(leftRemote, bad); err != nil {
			t.Fatal(err)
		}
		if err := wire.WriteUoT(leftRemote, good); err != nil {
			t.Fatal(err)
		}
		got, err := wire.ReadUoT(rightRemote)
		if err != nil || !bytes.Equal(got, good) {
			t.Fatalf("forwarded packet = %x, %v; want %x", got, err, good)
		}
	}
	// The reverse direction is not a Portal-to-Egress injection and remains
	// byte-for-byte transparent.
	if err := wire.WriteUoT(rightRemote, []byte{9}); err != nil {
		t.Fatal(err)
	}
	if got, err := wire.ReadUoT(leftRemote); err != nil || !bytes.Equal(got, []byte{9}) {
		t.Fatalf("reverse packet = %x, %v", got, err)
	}
	_ = leftRemote.Close()
	_ = rightRemote.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("relayUoTPair did not finish")
	}
}

func TestBridgeUoTDropsInvalidVectorPacketsOnly(t *testing.T) {
	qconn := &relayQIOConn{max: 1200, sent: make(chan []byte, 8)}
	router := dgram.NewRouter(qconn, 0)
	flow := router.Register(11)
	tlsLocal, tlsRemote := net.Pipe()
	quicLocal, quicRemote := net.Pipe()
	defer tlsRemote.Close()
	defer quicRemote.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		bridgeUoT(
			&pipe{Reader: tlsLocal, write: tlsLocal, closer: tlsLocal},
			router, flow,
			&pipe{Reader: quicLocal, write: quicLocal, closer: quicLocal},
			nil, nil, true, true, 0,
		)
	}()
	good := addressedPacket(t, "Upstream.test", []byte("payload"))
	for _, bad := range invalidSocketPackets() {
		if err := wire.WriteUoT(tlsRemote, bad); err != nil {
			t.Fatal(err)
		}
		if err := wire.WriteUoT(tlsRemote, good); err != nil {
			t.Fatal(err)
		}
		select {
		case frame := <-qconn.sent:
			d, err := wire.DecodeDatagram(frame)
			if err != nil || !bytes.Equal(d.Payload, good) {
				t.Fatalf("sent datagram = %x, %v; want %x", d.Payload, err, good)
			}
		case <-time.After(time.Second):
			t.Fatal("valid packet was not forwarded")
		}
	}
	// Egress-to-Vector packets are forwarded unchanged.
	flow.C <- []byte{9}
	if got, err := wire.ReadUoT(tlsRemote); err != nil || !bytes.Equal(got, []byte{9}) {
		t.Fatalf("reverse packet = %x, %v", got, err)
	}
	_ = tlsRemote.Close()
	_ = quicRemote.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("bridgeUoT did not finish")
	}
}

func TestBridgeUoTDropsInvalidQUICVectorPacketsOnly(t *testing.T) {
	qconn := &relayQIOConn{max: 1200, sent: make(chan []byte, 8)}
	router := dgram.NewRouter(qconn, 0)
	flow := router.Register(11)
	tlsLocal, tlsRemote := net.Pipe()
	quicLocal, quicRemote := net.Pipe()
	defer tlsRemote.Close()
	defer quicRemote.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		bridgeUoT(
			&pipe{Reader: tlsLocal, write: tlsLocal, closer: tlsLocal},
			router, flow,
			&pipe{Reader: quicLocal, write: quicLocal, closer: quicLocal},
			nil, nil, false, true, 0,
		)
	}()
	good := addressedPacket(t, "Upstream.test", []byte("payload"))
	for _, bad := range invalidSocketPackets() {
		flow.C <- bad
		flow.C <- good
		_ = tlsRemote.SetReadDeadline(time.Now().Add(time.Second))
		got, err := wire.ReadUoT(tlsRemote)
		if err != nil || !bytes.Equal(got, good) {
			t.Fatalf("forwarded packet = %x, %v; want %x", got, err, good)
		}
	}
	// TLS Egress-to-QUIC Vector packets remain byte-for-byte transparent.
	if err := wire.WriteUoT(tlsRemote, []byte{9}); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-qconn.sent:
		d, err := wire.DecodeDatagram(frame)
		if err != nil || !bytes.Equal(d.Payload, []byte{9}) {
			t.Fatalf("reverse datagram = %x, %v", d.Payload, err)
		}
	case <-time.After(time.Second):
		t.Fatal("reverse packet was not forwarded")
	}
	_ = tlsRemote.Close()
	_ = quicRemote.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("bridgeUoT did not finish")
	}
}

func TestBridgeUDPDropsInvalidVectorPacketsOnly(t *testing.T) {
	fromConn := &relayQIOConn{max: 1200, sent: make(chan []byte, 8)}
	toConn := &relayQIOConn{max: 1200, sent: make(chan []byte, 8)}
	from := dgram.NewRouter(fromConn, 0)
	to := dgram.NewRouter(toConn, 0)
	left := from.Register(11)
	right := to.Register(12)
	fromLocal, fromRemote := net.Pipe()
	toLocal, toRemote := net.Pipe()
	defer fromRemote.Close()
	defer toRemote.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		bridgeUDP(
			from, left, &pipe{Reader: fromLocal, write: fromLocal, closer: fromLocal},
			to, right, &pipe{Reader: toLocal, write: toLocal, closer: toLocal},
			nil, nil, true, 0,
		)
	}()
	good := addressedPacket(t, "Upstream.test", []byte("payload"))
	for _, bad := range invalidSocketPackets() {
		left.C <- bad
		left.C <- good
		select {
		case frame := <-toConn.sent:
			d, err := wire.DecodeDatagram(frame)
			if err != nil || !bytes.Equal(d.Payload, good) {
				t.Fatalf("sent datagram = %x, %v; want %x", d.Payload, err, good)
			}
		case <-time.After(time.Second):
			t.Fatal("valid packet was not forwarded")
		}
	}
	right.C <- []byte{9}
	select {
	case frame := <-fromConn.sent:
		d, err := wire.DecodeDatagram(frame)
		if err != nil || !bytes.Equal(d.Payload, []byte{9}) {
			t.Fatalf("reverse datagram = %x, %v", d.Payload, err)
		}
	case <-time.After(time.Second):
		t.Fatal("reverse packet was not forwarded")
	}
	_ = fromRemote.Close()
	_ = toRemote.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("bridgeUDP did not finish")
	}
}

func TestValidSocketPacketRejectsZeroPortAndAcceptsMappedIPv6(t *testing.T) {
	mapped := netip.MustParseAddr("::ffff:127.0.0.1").As16()
	mappedPacket := append([]byte{4}, mapped[:]...)
	mappedPacket = append(mappedPacket, 0, 53)
	if !validSocketPacket(mappedPacket) {
		t.Fatal("validSocketPacket rejected a mapped IPv6 target with nonzero port")
	}
	mappedPacket[len(mappedPacket)-2], mappedPacket[len(mappedPacket)-1] = 0, 0
	for _, packet := range [][]byte{
		{1, 127, 0, 0, 1, 0, 0},
		mappedPacket,
	} {
		if validSocketPacket(packet) {
			t.Fatalf("validSocketPacket(%x) = true", packet)
		}
	}
}

func TestDirectMappedIPv6TargetPreservesCodecAndDialsIPv4(t *testing.T) {
	target, err := wire.NewIPTarget(netip.MustParseAddr("::ffff:127.0.0.1"), 53)
	if err != nil {
		t.Fatal(err)
	}
	host, err := directTargetHost(target)
	if err != nil || host != "::ffff:127.0.0.1" {
		t.Fatalf("directTargetHost = %q, %v; want mapped IPv6 literal", host, err)
	}
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			var gotNetwork, gotAddress string
			d := Direct{}
			_, err := d.dialTarget(context.Background(), target, network, time.Second, func(_ context.Context, gotNet, address string, _ net.Addr) (net.Conn, error) {
				gotNetwork, gotAddress = gotNet, address
				return nil, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if gotNetwork != network+"4" || gotAddress != "127.0.0.1:53" {
				t.Fatalf("dial = %s %s, want %s4 127.0.0.1:53", gotNetwork, gotAddress, network)
			}
		})
	}
}

func TestDirectMappedIPv6TargetDialsRealIPv4Socket(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	target, err := wire.NewIPTarget(netip.MustParseAddr("::ffff:127.0.0.1"), port)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := (Direct{}).DialTCP(ctx, target)
	if err != nil {
		t.Fatalf("DialTCP mapped target: %v", err)
	}
	defer conn.Close()
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	server.Close()
}
