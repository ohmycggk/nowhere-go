package vector

import (
	"errors"
	"io"
	"net"
	"testing"

	"github.com/ohmycggk/nowhere-go/wire"
)

type flushRecordingConn struct {
	net.Conn
	flushes int
	err     error
}

func (c *flushRecordingConn) Flush() error {
	c.flushes++
	return c.err
}

func TestUoTWritePacketFlushesEveryAcceptedFrame(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	go io.Copy(io.Discard, remote)
	conn := &flushRecordingConn{Conn: local}
	uot := &uotConn{Conn: conn, socket: true}
	target, err := wire.NewDomainTarget("example.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := wire.AppendTarget(nil, target)
	if err != nil {
		t.Fatal(err)
	}
	packet = append(packet, []byte("first")...)
	if sent, err := uot.WritePacket(packet); !sent || err != nil {
		t.Fatalf("first WritePacket = %v, %v", sent, err)
	}
	if sent, err := uot.WritePacket(packet); !sent || err != nil {
		t.Fatalf("second WritePacket = %v, %v", sent, err)
	}
	if conn.flushes != 2 {
		t.Fatalf("flushes = %d, want one per packet", conn.flushes)
	}
	if sent, err := uot.WritePacket([]byte("invalid")); sent || err != nil {
		t.Fatalf("invalid WritePacket = %v, %v", sent, err)
	}
	if conn.flushes != 2 {
		t.Fatal("invalid packet was flushed or injected")
	}
}

func TestUoTWritePacketPropagatesFlushError(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	go io.Copy(io.Discard, remote)
	want := errors.New("flush failed")
	conn := &flushRecordingConn{Conn: local, err: want}
	uot := &uotConn{Conn: conn, socket: true}
	packet := []byte{atypIPv4ForVectorTest, 127, 0, 0, 1, 0, 53, 1}
	if sent, err := uot.WritePacket(packet); !sent || !errors.Is(err, want) {
		t.Fatalf("WritePacket = %v, %v; want true, flush error", sent, err)
	}
	if conn.flushes != 1 {
		t.Fatalf("flushes = %d, want 1", conn.flushes)
	}
}

const atypIPv4ForVectorTest = 0x01
