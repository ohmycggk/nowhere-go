package flowio

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type packetResultWriter struct {
	sent bool
	err  error
}

func (w packetResultWriter) WritePacket([]byte) (bool, error) { return w.sent, w.err }
func (w packetResultWriter) Write(p []byte) (int, error) {
	return 0, errors.New("packet result writer fallback must not run")
}

type shortPacketWriter struct{}

func (shortPacketWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

type failingPacketWriter struct{ err error }

func (w failingPacketWriter) Write([]byte) (int, error) { return 0, w.err }

func TestWritePacketFallback(t *testing.T) {
	var dst bytes.Buffer
	if sent, err := WritePacket(&dst, []byte("packet")); !sent || err != nil {
		t.Fatalf("WritePacket = %v, %v", sent, err)
	}
	if got := dst.String(); got != "packet" {
		t.Fatalf("written packet = %q", got)
	}
	if sent, err := WritePacket(shortPacketWriter{}, []byte("packet")); sent || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short WritePacket = %v, %v", sent, err)
	}
	transportErr := errors.New("transport failed")
	if sent, err := WritePacket(failingPacketWriter{err: transportErr}, []byte("packet")); sent || !errors.Is(err, transportErr) {
		t.Fatalf("failed WritePacket = %v, %v", sent, err)
	}
}

func TestWritePacketUsesStructuralResult(t *testing.T) {
	transportErr := errors.New("transport failed")
	for _, tc := range []struct {
		name string
		w    packetResultWriter
		want bool
		err  error
	}{
		{name: "sent", w: packetResultWriter{sent: true}, want: true},
		{name: "consumed drop", w: packetResultWriter{}},
		{name: "fatal", w: packetResultWriter{err: transportErr}, err: transportErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sent, err := WritePacket(tc.w, []byte("packet"))
			if sent != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("WritePacket = %v, %v; want %v, %v", sent, err, tc.want, tc.err)
			}
		})
	}
}
