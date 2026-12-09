package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestV361DatagramExactBytes(t *testing.T) {
	t.Run("data", func(t *testing.T) {
		frame, err := EncodeData(7, []byte{0xde, 0xad})
		if err != nil {
			t.Fatal(err)
		}
		want := []byte{0x00, 0x00, 0x00, 0x07, 0xde, 0xad}
		if !bytes.Equal(frame, want) {
			t.Fatalf("DATA = %x, want %x", frame, want)
		}
		decoded, err := DecodeDatagram(frame)
		if err != nil {
			t.Fatal(err)
		}
		if decoded.Type != frameData || decoded.FlowID != 7 || !bytes.Equal(decoded.Payload, []byte{0xde, 0xad}) {
			t.Fatalf("decoded DATA = %+v", decoded)
		}
		if &decoded.Payload[0] != &frame[4] {
			t.Fatal("decoded DATA payload does not alias input")
		}
	})

	t.Run("empty data", func(t *testing.T) {
		frame, err := EncodeData(7, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(frame, []byte{0x00, 0x00, 0x00, 0x07}) {
			t.Fatalf("empty DATA = %x", frame)
		}
		decoded, err := DecodeDatagram(frame)
		if err != nil || decoded.Type != frameData || len(decoded.Payload) != 0 {
			t.Fatalf("decoded empty DATA = %+v, %v", decoded, err)
		}
	})

	t.Run("close", func(t *testing.T) {
		frame, err := EncodeClose(7)
		if err != nil {
			t.Fatal(err)
		}
		want := []byte{0x80, 0x00, 0x00, 0x07}
		if !bytes.Equal(frame, want) {
			t.Fatalf("CLOSE = %x, want %x", frame, want)
		}
		decoded, err := DecodeDatagram(frame)
		if err != nil || decoded.Type != frameClose || decoded.FlowID != 7 {
			t.Fatalf("decoded CLOSE = %+v, %v", decoded, err)
		}
	})

	t.Run("fragment", func(t *testing.T) {
		frame := []byte{
			0x40, 0x00, 0x00, 0x07,
			0x01, 0x02, 0x03, 0x04,
			0x01, 0x02, 0x00, 0x05,
			0x63, 0x64,
		}
		decoded, err := DecodeDatagram(frame)
		if err != nil {
			t.Fatal(err)
		}
		if decoded.Type != frameFragment || decoded.FlowID != 7 || decoded.PacketID != 0x01020304 ||
			decoded.Index != 1 || decoded.Count != 2 || decoded.Total != 5 || !bytes.Equal(decoded.Payload, []byte("cd")) {
			t.Fatalf("decoded FRAGMENT = %+v", decoded)
		}
	})
}

func TestV361DecodeDatagramRejectsMalformedFrames(t *testing.T) {
	validFragment := testFragmentFrame(7, 1, 0, 2, 5, []byte("ab"))
	shortFragment := make([]byte, 11)
	copy(shortFragment, testDatagramHeader(frameFragment, 7))
	closeWithPayload := append(testDatagramHeader(frameClose, 7), 0)
	zeroPacketID := testFragmentFrame(7, 0, 0, 2, 4, []byte("ab"))
	countOne := testFragmentFrame(7, 1, 0, 1, 2, []byte("ab"))
	indexAtCount := testFragmentFrame(7, 1, 2, 2, 4, []byte("ab"))
	zeroTotal := testFragmentFrame(7, 1, 0, 2, 0, []byte("ab"))
	totalBelowCount := testFragmentFrame(7, 1, 0, 2, 1, []byte("ab"))
	emptyPayload := testFragmentFrame(7, 1, 0, 2, 2, nil)
	impossibleLength := testFragmentFrame(7, 1, 0, 2, 3, []byte("abc"))

	tests := []struct {
		name  string
		input []byte
	}{
		{name: "empty", input: nil},
		{name: "short data header", input: []byte{0, 0, 0}},
		{name: "zero flow id", input: []byte{0, 0, 0, 0}},
		{name: "reserved frame type", input: testDatagramHeader(3, 7)},
		{name: "close payload", input: closeWithPayload},
		{name: "short fragment header", input: shortFragment},
		{name: "zero packet id", input: zeroPacketID},
		{name: "count one", input: countOne},
		{name: "index at count", input: indexAtCount},
		{name: "zero total", input: zeroTotal},
		{name: "total below count", input: totalBelowCount},
		{name: "empty fragment payload", input: emptyPayload},
		{name: "impossible fragment length", input: impossibleLength},
		{name: "unmodified valid fragment", input: validFragment},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DecodeDatagram(tt.input)
			if tt.name == "unmodified valid fragment" {
				if err != nil {
					t.Fatalf("valid fragment rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("DecodeDatagram(%x) was accepted", tt.input)
			}
		})
	}
}

func TestV361UDPPayloadSizeBoundaries(t *testing.T) {
	payload := bytes.Repeat([]byte{0xa5}, MaxUDPPacket)
	frame, err := EncodeData(7, payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) != 4+MaxUDPPacket || !bytes.Equal(frame[:4], []byte{0, 0, 0, 7}) || !bytes.Equal(frame[4:], payload) {
		t.Fatalf("maximum DATA frame length/header/payload mismatch: len=%d header=%x", len(frame), frame[:4])
	}
	decoded, err := DecodeDatagram(frame)
	if err != nil || !bytes.Equal(decoded.Payload, payload) {
		t.Fatalf("maximum DATA decode: payload=%d error=%v", len(decoded.Payload), err)
	}

	tooLarge := bytes.Repeat([]byte{0xa5}, MaxUDPPacket+1)
	if frame, err := EncodeData(7, tooLarge); !errors.Is(err, ErrDatagramTooLarge) || frame != nil {
		t.Fatalf("EncodeData oversize = %x, %v", frame, err)
	}
	oversizeFrame := append(testDatagramHeader(frameData, 7), tooLarge...)
	if _, err := DecodeDatagram(oversizeFrame); !errors.Is(err, ErrDatagramTooLarge) {
		t.Fatalf("DecodeDatagram oversize error = %v", err)
	}
	if frames, err := EncodePacket(7, 1, tooLarge, 1200); !errors.Is(err, ErrDatagramTooLarge) || frames != nil {
		t.Fatalf("EncodePacket oversize = %d frames, %v", len(frames), err)
	}

	frames, err := EncodePacket(7, 1, payload, 4+MaxUDPPacket)
	if err != nil || len(frames) != 1 {
		t.Fatalf("maximum DATA packet = %d frames, %v", len(frames), err)
	}
	if !bytes.Equal(frames[0], frame) {
		t.Fatal("maximum DATA packet differs from EncodeData")
	}
	frames, err = EncodePacket(7, 1, payload, 3+MaxUDPPacket)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 {
		t.Fatalf("maximum fragmented packet = %d frames, want 2", len(frames))
	}
	for i, fragment := range frames {
		decoded, err := DecodeDatagram(fragment)
		if err != nil {
			t.Fatal(err)
		}
		if decoded.Type != frameFragment || decoded.Count != 2 || decoded.Index != uint8(i) || decoded.Total != MaxUDPPacket {
			t.Fatalf("fragment %d = %+v", i, decoded)
		}
	}
}

func TestV361EncodePacketInvalidCapacityIsDroppable(t *testing.T) {
	tests := []struct {
		name    string
		max     int
		payload []byte
	}{
		{name: "negative limit", max: -1, payload: []byte("x")},
		{name: "zero limit", max: 0, payload: []byte("x")},
		{name: "below data header", max: udpHeaderLen - 1, payload: []byte("x")},
		{name: "no data capacity", max: udpHeaderLen, payload: []byte("x")},
		{name: "no fragment capacity", max: udpFragmentHeaderLen, payload: bytes.Repeat([]byte{0x5a}, udpFragmentHeaderLen-udpHeaderLen+1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			frames, err := EncodePacket(7, 1, tt.payload, tt.max)
			if !errors.Is(err, ErrDatagramTooLarge) || frames != nil {
				t.Fatalf("EncodePacket(max=%d) = %d frames, %v; want nil, ErrDatagramTooLarge", tt.max, len(frames), err)
			}
		})
	}
}

func TestV361EncodePacketFragmentCountBoundary(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5a}, 510)
	frames, err := EncodePacket(7, 9, payload, 14)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 255 {
		t.Fatalf("fragment count = %d, want 255", len(frames))
	}
	for i, frame := range frames {
		if len(frame) != 14 {
			t.Fatalf("fragment %d length = %d, want 14", i, len(frame))
		}
		wantHeader := []byte{
			0x40, 0x00, 0x00, 0x07,
			0x00, 0x00, 0x00, 0x09,
			byte(i), 255, 0x01, 0xfe,
		}
		if !bytes.Equal(frame[:12], wantHeader) {
			t.Fatalf("fragment %d header = %x, want %x", i, frame[:12], wantHeader)
		}
		if !bytes.Equal(frame[12:], payload[i*2:i*2+2]) {
			t.Fatalf("fragment %d payload = %x", i, frame[12:])
		}
	}

	tooMany := bytes.Repeat([]byte{0x5a}, 512)
	frames, err = EncodePacket(7, 9, tooMany, 14)
	if !errors.Is(err, ErrFragmentLimit) || frames != nil {
		t.Fatalf("256-fragment packet = %d frames, %v; want ErrFragmentLimit", len(frames), err)
	}
}

func testDatagramHeader(frameType byte, flowID uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, (uint32(frameType)<<frameTypeShift)|flowID)
	return out
}

func testFragmentFrame(flowID, packetID uint32, index, count byte, total uint16, payload []byte) []byte {
	out := testDatagramHeader(frameFragment, flowID)
	out = binary.BigEndian.AppendUint32(out, packetID)
	out = append(out, index, count)
	out = binary.BigEndian.AppendUint16(out, total)
	return append(out, payload...)
}
