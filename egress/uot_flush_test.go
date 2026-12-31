package egress

import (
	"bytes"
	"errors"
	"testing"
)

type flushTrackingWriter struct {
	bytes.Buffer
	flushes int
	err     error
}

func (w *flushTrackingWriter) Flush() error {
	w.flushes++
	return w.err
}

func TestWriteUoTFlushesEveryPacketAndPropagatesError(t *testing.T) {
	w := &flushTrackingWriter{}
	for _, pkt := range [][]byte{[]byte("one"), []byte("two")} {
		if err := writeUoT(w, pkt); err != nil {
			t.Fatal(err)
		}
	}
	if w.flushes != 2 {
		t.Fatalf("flushes = %d, want one per packet", w.flushes)
	}
	w.err = errors.New("flush failed")
	if err := writeUoT(w, []byte("three")); !errors.Is(err, w.err) {
		t.Fatalf("writeUoT flush error = %v", err)
	}
}
