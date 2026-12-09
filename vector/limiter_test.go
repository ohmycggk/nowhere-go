package vector

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/flowio"
	"github.com/ohmycggk/nowhere-go/wire"
)

type limitedRateConn struct {
	readData   []byte
	readCalled chan struct{}
	readOnce   sync.Once
	writeCalls atomic.Int32
	closed     chan struct{}
	closeOnce  sync.Once
}

func newLimitedRateConn(n int) *limitedRateConn {
	return &limitedRateConn{
		readData:   bytes.Repeat([]byte("x"), n),
		readCalled: make(chan struct{}),
		closed:     make(chan struct{}),
	}
}

func (c *limitedRateConn) Read(p []byte) (int, error) {
	c.readOnce.Do(func() { close(c.readCalled) })
	return copy(p, c.readData), nil
}

func (c *limitedRateConn) Write(p []byte) (int, error) {
	c.writeCalls.Add(1)
	return len(p), nil
}

func (c *limitedRateConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}
func (c *limitedRateConn) LocalAddr() net.Addr              { return nil }
func (c *limitedRateConn) RemoteAddr() net.Addr             { return nil }
func (c *limitedRateConn) SetDeadline(time.Time) error      { return nil }
func (c *limitedRateConn) SetReadDeadline(time.Time) error  { return nil }
func (c *limitedRateConn) SetWriteDeadline(time.Time) error { return nil }

type limitedPacketConn struct {
	*limitedRateConn
	sent  bool
	err   error
	calls atomic.Int32
}

func (c *limitedPacketConn) WritePacket([]byte) (bool, error) {
	c.calls.Add(1)
	return c.sent, c.err
}

func TestLimitedConnWritePacketForwardsStructuralResult(t *testing.T) {
	transportErr := errors.New("packet transport failed")
	for _, tc := range []struct {
		name string
		sent bool
		err  error
	}{
		{name: "sent", sent: true},
		{name: "consumed drop"},
		{name: "fatal", err: transportErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := &limitedPacketConn{limitedRateConn: newLimitedRateConn(0), sent: tc.sent, err: tc.err}
			conn := newLimitedPacketConn(raw, nil, nil)
			sent, err := conn.WritePacket([]byte("packet"))
			if sent != tc.sent || !errors.Is(err, tc.err) {
				t.Fatalf("WritePacket = %v, %v; want %v, %v", sent, err, tc.sent, tc.err)
			}
			if got := raw.calls.Load(); got != 1 {
				t.Fatalf("forwarded packets = %d, want 1", got)
			}
			if tc.err == nil && !tc.sent {
				if n, err := conn.Write([]byte("packet")); n != 6 || err != nil {
					t.Fatalf("public Write = %d, %v; want 6, nil", n, err)
				}
			}
		})
	}
}

type limitedPartialWriteConn struct {
	*limitedRateConn
	n   int
	err error
}

func (c *limitedPartialWriteConn) Write([]byte) (int, error) {
	c.writeCalls.Add(1)
	return c.n, c.err
}

func TestLimitedConnStreamWritePreservesPartialResult(t *testing.T) {
	writeErr := errors.New("stream write failed")
	raw := &limitedPartialWriteConn{limitedRateConn: newLimitedRateConn(0), n: 3, err: writeErr}
	conn := newLimitedStreamConn(raw, nil, nil)
	n, err := conn.Write([]byte("abcdef"))
	if n != 3 || !errors.Is(err, writeErr) {
		t.Fatalf("stream Write = %d, %v; want 3, %v", n, err, writeErr)
	}
	if got := raw.writeCalls.Load(); got != 1 {
		t.Fatalf("underlying writes = %d, want 1", got)
	}
}

type limitedValidatorConn struct {
	*limitedRateConn
	valid       bool
	packetCalls atomic.Int32
}

func (c *limitedValidatorConn) validPacket([]byte) bool { return c.valid }
func (c *limitedValidatorConn) WritePacket([]byte) (bool, error) {
	c.packetCalls.Add(1)
	return true, nil
}

func TestLimitedConnValidatesSocketPacketBeforeRateLimit(t *testing.T) {
	up := flowio.NewMbps(1)
	if err := up.WaitN(context.Background(), 125000); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw := &limitedValidatorConn{limitedRateConn: newLimitedRateConn(0)}
	conn := newLimitedPacketConn(raw, up, nil)
	conn.ctx = ctx
	packet := make([]byte, wire.MaxUDPPacket)
	if sent, err := conn.WritePacket(packet); sent || err != nil {
		t.Fatalf("invalid WritePacket = %v, %v; want false, nil", sent, err)
	}
	if n, err := conn.Write(packet); n != len(packet) || err != nil {
		t.Fatalf("invalid public Write = %d, %v; want %d, nil", n, err, len(packet))
	}
	if got := raw.packetCalls.Load(); got != 0 {
		t.Fatalf("invalid packet reached transport %d times", got)
	}
}

func TestLimitedConnCloseUnblocksRateWaits(t *testing.T) {
	const size = 250000 // twice the one-megabit burst

	t.Run("read", func(t *testing.T) {
		raw := newLimitedRateConn(size)
		conn := newLimitedStreamConn(raw, nil, flowio.NewMbps(1))
		type result struct {
			n   int
			err error
		}
		done := make(chan result, 1)
		go func() {
			n, err := conn.Read(make([]byte, size))
			done <- result{n: n, err: err}
		}()
		select {
		case <-raw.readCalled:
		case <-time.After(time.Second):
			t.Fatal("Read did not reach the limiter")
		}
		time.Sleep(10 * time.Millisecond)
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-done:
			if got.n != size || !errors.Is(got.err, context.Canceled) {
				t.Fatalf("Read = %d, %v; want %d, context.Canceled", got.n, got.err, size)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("Close did not unblock the download limiter")
		}
	})

	t.Run("write", func(t *testing.T) {
		raw := newLimitedRateConn(0)
		conn := newLimitedStreamConn(raw, flowio.NewMbps(1), nil)
		done := make(chan error, 1)
		go func() {
			_, err := conn.Write(make([]byte, size))
			done <- err
		}()
		time.Sleep(20 * time.Millisecond)
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Write error = %v, want context.Canceled", err)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("Close did not unblock the upload limiter")
		}
		if got := raw.writeCalls.Load(); got != 0 {
			t.Fatalf("underlying writes = %d, want 0", got)
		}
	})
}
