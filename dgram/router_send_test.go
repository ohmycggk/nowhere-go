package dgram

import (
	"bytes"
	"errors"
	"testing"

	"github.com/ohmycggk/nowhere-go/wire"
)

type routerSendRecordingConn struct {
	supportTestConn
	sent    [][]byte
	sendErr error
}

func (c *routerSendRecordingConn) SendDatagram(frame []byte) error {
	c.sent = append(c.sent, append([]byte(nil), frame...))
	return c.sendErr
}

func TestV361RouterSendPreservesEncodingSentinelsAndSendsNoFrames(t *testing.T) {
	tests := []struct {
		name    string
		max     int
		payload []byte
		want    error
	}{
		{
			name:    "datagram too large",
			max:     1200,
			payload: make([]byte, wire.MaxUDPPacket+1),
			want:    wire.ErrDatagramTooLarge,
		},
		{
			name:    "fragment limit",
			max:     14,
			payload: bytes.Repeat([]byte{0x5a}, 512),
			want:    wire.ErrFragmentLimit,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := &routerSendRecordingConn{supportTestConn: supportTestConn{max: tt.max}}
			router := NewRouter(conn, 0)
			err := router.Send(7, tt.payload)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Router.Send error = %v, want %v", err, tt.want)
			}
			if len(conn.sent) != 0 {
				t.Fatalf("Router.Send emitted %d frames after encode failure", len(conn.sent))
			}
		})
	}
}

func TestRouterSendFastDataMatchesEncodeData(t *testing.T) {
	for _, payload := range [][]byte{nil, []byte("addressed"), bytes.Repeat([]byte{0xa5}, 1196)} {
		conn := &routerSendRecordingConn{supportTestConn: supportTestConn{max: 1200}}
		router := NewRouter(conn, 0)
		if err := router.Send(wire.MaxFlowID, payload); err != nil {
			t.Fatal(err)
		}
		want, err := wire.EncodeData(wire.MaxFlowID, payload)
		if err != nil {
			t.Fatal(err)
		}
		if len(conn.sent) != 1 || !bytes.Equal(conn.sent[0], want) {
			t.Fatalf("Send(%d bytes) emitted %x, want one DATA frame %x", len(payload), conn.sent, want)
		}
	}
}

func TestV361RouterSendSubtractsOverheadAtOrBelowLimit(t *testing.T) {
	tests := []struct {
		name     string
		max      int
		overhead int
	}{
		{name: "overhead exceeds limit", max: 10, overhead: 12},
		{name: "overhead equals limit", max: 12, overhead: 12},
		{name: "effective limit has no fragment capacity", max: 16, overhead: 12},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := &routerSendRecordingConn{supportTestConn: supportTestConn{max: tt.max}}
			router := NewRouter(conn, 0)
			router.SetOverhead(tt.overhead)
			err := router.Send(7, []byte("x"))
			if !errors.Is(err, wire.ErrDatagramTooLarge) {
				t.Fatalf("Router.Send error = %v, want ErrDatagramTooLarge", err)
			}
			if len(conn.sent) != 0 {
				t.Fatalf("Router.Send emitted %d frames after overhead exhausted capacity", len(conn.sent))
			}
		})
	}
}

func TestV361RouterSendWritesEveryFragment(t *testing.T) {
	conn := &routerSendRecordingConn{supportTestConn: supportTestConn{max: 17}}
	router := NewRouter(conn, 0)
	payload := []byte("abcdefghijklmn")
	if err := router.Send(7, payload); err != nil {
		t.Fatal(err)
	}
	if len(conn.sent) != 3 {
		t.Fatalf("Router.Send emitted %d frames, want 3", len(conn.sent))
	}
	for i, frame := range conn.sent {
		decoded, err := wire.DecodeDatagram(frame)
		if err != nil {
			t.Fatal(err)
		}
		start := i * 5
		end := start + 5
		if end > len(payload) {
			end = len(payload)
		}
		if decoded.Type != 1 || decoded.FlowID != 7 || decoded.PacketID != 1 ||
			decoded.Index != uint8(i) || decoded.Count != 3 || decoded.Total != uint16(len(payload)) ||
			!bytes.Equal(decoded.Payload, payload[start:end]) {
			t.Fatalf("fragment %d = %+v, payload %x", i, decoded, decoded.Payload)
		}
	}
}

func TestV361PacketConnWritePreservesEncodingSentinel(t *testing.T) {
	conn := &routerSendRecordingConn{supportTestConn: supportTestConn{max: 1200}}
	router := NewRouter(conn, 0)
	flow := router.Register(7)
	packetConn := &PacketConn{Router: router, Flow: flow}
	n, err := packetConn.Write(make([]byte, wire.MaxUDPPacket+1))
	if n != 0 || !errors.Is(err, wire.ErrDatagramTooLarge) {
		t.Fatalf("PacketConn.Write = %d, %v; want 0, ErrDatagramTooLarge", n, err)
	}
	if len(conn.sent) != 0 {
		t.Fatalf("PacketConn.Write emitted %d frames after encode failure", len(conn.sent))
	}
}
