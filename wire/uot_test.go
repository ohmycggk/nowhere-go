package wire

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestV361WriteUoTExactBytesAndPayloadBoundary(t *testing.T) {
	maximum := bytes.Repeat([]byte{0xa5}, MaxUDPPacket)
	tests := []struct {
		name    string
		payload []byte
		prefix  []byte
	}{
		{name: "empty", payload: nil, prefix: []byte{0x00, 0x00}},
		{name: "small", payload: []byte{0xde, 0xad}, prefix: []byte{0x00, 0x02}},
		{name: "maximum", payload: maximum, prefix: []byte{0xff, 0xff}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out writeCountBuffer
			if err := WriteUoT(&out, tt.payload); err != nil {
				t.Fatal(err)
			}
			if out.writes != 1 {
				t.Fatalf("WriteUoT made %d writes, want 1", out.writes)
			}
			want := append(append([]byte(nil), tt.prefix...), tt.payload...)
			if !bytes.Equal(out.Bytes(), want) {
				t.Fatalf("UoT frame length/prefix/payload mismatch: len=%d prefix=%x", out.Len(), out.Bytes()[:2])
			}
			decoded, err := ReadUoT(bytes.NewReader(out.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(decoded, tt.payload) {
				t.Fatalf("decoded UoT payload length = %d, want %d", len(decoded), len(tt.payload))
			}
		})
	}
}

func TestV361WriteUoTRejectsOversizeWithoutWriting(t *testing.T) {
	var out writeCountBuffer
	if err := WriteUoT(&out, make([]byte, MaxUDPPacket+1)); !errors.Is(err, ErrDatagramTooLarge) {
		t.Fatalf("WriteUoT oversize error = %v", err)
	}
	if out.writes != 0 || out.Len() != 0 {
		t.Fatalf("WriteUoT oversize made %d writes and %d bytes", out.writes, out.Len())
	}
}

func TestV361ReadUoTMultipleFramesAndTruncation(t *testing.T) {
	var stream bytes.Buffer
	first := []byte("first")
	second := []byte("second")
	if err := WriteUoT(&stream, first); err != nil {
		t.Fatal(err)
	}
	if err := WriteUoT(&stream, nil); err != nil {
		t.Fatal(err)
	}
	if err := WriteUoT(&stream, second); err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]byte{first, {}, second} {
		got, err := ReadUoT(&stream)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("ReadUoT = %x, want %x", got, want)
		}
	}
	if stream.Len() != 0 {
		t.Fatalf("%d bytes remain after three UoT frames", stream.Len())
	}

	if _, err := ReadUoT(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		t.Fatalf("clean EOF error = %v", err)
	}
	for _, input := range [][]byte{{0x00}, {0x00, 0x01}, {0x00, 0x02, 0xaa}} {
		if _, err := ReadUoT(bytes.NewReader(input)); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("ReadUoT(%x) error = %v, want unexpected EOF", input, err)
		}
	}
}
