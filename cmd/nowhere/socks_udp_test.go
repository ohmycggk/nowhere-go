package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/nw2/wire"
)

func newTestAddressedSOCKSConn(t *testing.T) (*socksAddressedUDPConn, *net.UDPConn, net.Conn) {
	t.Helper()
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.DialUDP("udp", nil, relay.LocalAddr().(*net.UDPAddr))
	if err != nil {
		_ = relay.Close()
		t.Fatal(err)
	}
	control, peer := net.Pipe()
	conn := newSocksAddressedUDPConn(control, udp)
	t.Cleanup(func() {
		_ = conn.Close()
		_ = peer.Close()
		_ = relay.Close()
	})
	return conn, relay, peer
}

func TestSocksAddressedUDPPassthroughPreservesDomainBody(t *testing.T) {
	conn, relay, _ := newTestAddressedSOCKSConn(t)
	target, err := wire.NewDomainTarget("example.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := wire.EncodeTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	body := append(append([]byte(nil), addr...), []byte("upload")...)
	replyBody := append(append([]byte(nil), addr...), []byte("download")...)
	relayDone := make(chan []byte, 1)
	go func() {
		_ = relay.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 65535)
		n, src, err := relay.ReadFromUDP(buf)
		if err != nil {
			relayDone <- nil
			return
		}
		relayDone <- append([]byte(nil), buf[:n]...)
		reply, _ := encodeSocksUDP(target, replyBody[len(addr):])
		_, _ = relay.WriteToUDP(reply, src)
	}()
	if n, err := conn.Write(body); err != nil || n != len(body) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	select {
	case pkt := <-relayDone:
		if !bytes.Equal(pkt, append([]byte{0, 0, 0}, body...)) {
			t.Fatalf("relay packet = %x", pkt)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not receive upload")
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(replyBody))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, replyBody) {
		t.Fatalf("Read body = %x, want %x", got, replyBody)
	}
}

func TestSocksAddressedUDPDropsFragAndMalformedPackets(t *testing.T) {
	conn, relay, _ := newTestAddressedSOCKSConn(t)
	target, err := wire.NewDomainTarget("example.com", 53)
	if err != nil {
		t.Fatal(err)
	}
	frag, _ := encodeSocksUDP(target, []byte("frag"))
	frag[2] = 1
	malformed, _ := encodeSocksUDP(target, []byte("malformed"))
	malformed[0] = 1
	valid, _ := encodeSocksUDP(target, []byte("valid"))
	for _, pkt := range [][]byte{frag, malformed, valid} {
		if _, err := relay.WriteTo(pkt, conn.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 64)
	n, err := conn.Read(got)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := wire.EncodeTarget(target)
	want := append(append([]byte(nil), addr...), []byte("valid")...)
	if !bytes.Equal(got[:n], want) {
		t.Fatalf("Read = %x, want %x", got[:n], want)
	}
}

type transientReadUDPConn struct {
	net.Conn
	err  error
	read int
}

func (c *transientReadUDPConn) Read(p []byte) (int, error) {
	c.read++
	if c.read == 1 {
		return 0, c.err
	}
	return c.Conn.Read(p)
}

func TestSocksAddressedUDPTransientReadThenValid(t *testing.T) {
	control, peer := net.Pipe()
	flow := newTestUDPFlow()
	udp := &transientReadUDPConn{
		Conn: flow,
		err:  &net.OpError{Op: "read", Net: "udp", Err: syscall.ECONNREFUSED},
	}
	conn := newSocksAddressedUDPConn(control, udp)
	t.Cleanup(func() {
		_ = conn.Close()
		_ = peer.Close()
	})

	target, err := wire.NewDomainTarget("transient.example", 5353)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := wire.EncodeTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	body := append(append([]byte(nil), addr...), []byte("valid")...)
	flow.reads <- append([]byte{0, 0, 0}, body...)
	got := make([]byte, len(body))
	n, err := conn.Read(got)
	if err != nil || n != len(body) || !bytes.Equal(got, body) {
		t.Fatalf("Read after transient error = %d, %v, %x; want %x", n, err, got, body)
	}
}

func TestSocksAddressedUDPControlEOFAndBadDataAreTerminal(t *testing.T) {
	t.Run("eof", func(t *testing.T) {
		conn, _, peer := newTestAddressedSOCKSConn(t)
		done := make(chan error, 1)
		go func() {
			_, err := conn.Read(make([]byte, 64))
			done <- err
		}()
		_ = peer.Close()
		select {
		case err := <-done:
			if !errors.Is(err, io.EOF) {
				t.Fatalf("Read error = %v, want EOF", err)
			}
		case <-time.After(time.Second):
			t.Fatal("control EOF did not unblock Read")
		}
	})
	t.Run("bad data", func(t *testing.T) {
		conn, _, peer := newTestAddressedSOCKSConn(t)
		done := make(chan error, 1)
		go func() {
			_, err := conn.Read(make([]byte, 64))
			done <- err
		}()
		if _, err := peer.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if !errors.Is(err, errSocksUDPControlData) {
				t.Fatalf("Read error = %v, want control-data error", err)
			}
		case <-time.After(time.Second):
			t.Fatal("control data did not unblock Read")
		}
	})
}

func TestSocksAddressedUDPOrdinarySendFailureIsConsumed(t *testing.T) {
	conn, _, _ := newTestAddressedSOCKSConn(t)
	target, _ := wire.NewIPTarget(netip.MustParseAddr("127.0.0.1"), 53)
	addr, _ := wire.EncodeTarget(target)
	body := append(addr, 'x')
	_ = conn.udp.Close()
	if n, err := conn.Write(body); err != nil || n != len(body) {
		t.Fatalf("Write = %d, %v; want successful consumed datagram", n, err)
	}
}

func TestSocksAddressedUDPInvalidWriteIsConsumedDrop(t *testing.T) {
	conn, relay, _ := newTestAddressedSOCKSConn(t)
	body := []byte("not-a-target")
	if n, err := conn.Write(body); err != nil || n != len(body) {
		t.Fatalf("Write = %d, %v; want successful consumed drop", n, err)
	}
	_ = relay.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	buf := make([]byte, 64)
	if n, err := relay.Read(buf); err == nil {
		t.Fatalf("invalid body reached relay: %x", buf[:n])
	}
}

func TestSocksAddressedUDPCloseIsTerminal(t *testing.T) {
	conn, _, _ := newTestAddressedSOCKSConn(t)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("body")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write error = %v, want net.ErrClosed", err)
	}
	if _, err := conn.Read(make([]byte, 8)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Read error = %v, want net.ErrClosed", err)
	}
}

type shortWriteUDPConn struct{ net.Conn }

func (c shortWriteUDPConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return c.Conn.Write(p[:len(p)-1])
}

func TestSocksAddressedUDPWritePacketSemantics(t *testing.T) {
	newBody := func() []byte {
		target, _ := wire.NewIPTarget(netip.MustParseAddr("127.0.0.1"), 53)
		addr, _ := wire.EncodeTarget(target)
		return append(addr, 'x')
	}

	t.Run("full relay write", func(t *testing.T) {
		conn, relay, _ := newTestAddressedSOCKSConn(t)
		body := newBody()
		sent, err := conn.WritePacket(body)
		if !sent || err != nil {
			t.Fatalf("WritePacket = %v, %v; want true,nil", sent, err)
		}
		_ = relay.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 65535)
		n, err := relay.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if want := append([]byte{0, 0, 0}, body...); !bytes.Equal(buf[:n], want) {
			t.Fatalf("relay packet = %x, want %x", buf[:n], want)
		}
	})

	t.Run("invalid body is consumed drop", func(t *testing.T) {
		conn, _, _ := newTestAddressedSOCKSConn(t)
		if sent, err := conn.WritePacket([]byte("not-a-target")); sent || err != nil {
			t.Fatalf("WritePacket = %v, %v; want false,nil", sent, err)
		}
	})

	t.Run("ordinary send failure is consumed drop", func(t *testing.T) {
		conn, _, _ := newTestAddressedSOCKSConn(t)
		_ = conn.udp.Close()
		if sent, err := conn.WritePacket(newBody()); sent || err != nil {
			t.Fatalf("WritePacket = %v, %v; want false,nil", sent, err)
		}
	})

	t.Run("short relay write is consumed drop", func(t *testing.T) {
		control, peer := net.Pipe()
		udp := newTestUDPFlow()
		conn := newSocksAddressedUDPConn(control, shortWriteUDPConn{udp})
		t.Cleanup(func() {
			_ = conn.Close()
			_ = peer.Close()
		})
		if sent, err := conn.WritePacket(newBody()); sent || err != nil {
			t.Fatalf("WritePacket = %v, %v; want false,nil", sent, err)
		}
	})

	t.Run("local close is terminal", func(t *testing.T) {
		conn, _, _ := newTestAddressedSOCKSConn(t)
		_ = conn.Close()
		if sent, err := conn.WritePacket(newBody()); sent || !errors.Is(err, net.ErrClosed) {
			t.Fatalf("WritePacket = %v, %v; want false,net.ErrClosed", sent, err)
		}
	})

	t.Run("control EOF is terminal", func(t *testing.T) {
		conn, _, peer := newTestAddressedSOCKSConn(t)
		_ = peer.Close()
		select {
		case <-conn.done:
		case <-time.After(time.Second):
			t.Fatal("control EOF was not observed")
		}
		if sent, err := conn.WritePacket(newBody()); sent || !errors.Is(err, io.EOF) {
			t.Fatalf("WritePacket = %v, %v; want false,EOF", sent, err)
		}
	})

	t.Run("control data is terminal", func(t *testing.T) {
		conn, _, peer := newTestAddressedSOCKSConn(t)
		if _, err := peer.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-conn.done:
		case <-time.After(time.Second):
			t.Fatal("control data was not observed")
		}
		if sent, err := conn.WritePacket(newBody()); sent || !errors.Is(err, errSocksUDPControlData) {
			t.Fatalf("WritePacket = %v, %v; want false,control-data error", sent, err)
		}
	})
}

func TestSocksUDPBufferPoolsCoverMaxFrames(t *testing.T) {
	for name, pool := range map[string]*sync.Pool{
		"read":  &socksUDPReadBufPool,
		"write": &socksUDPWriteBufPool,
	} {
		bp, buf := getSocksUDPBuffer(pool)
		if len(buf) != socksUDPBufferSize || cap(buf) != socksUDPBufferSize {
			t.Fatalf("%s pooled buffer len/cap = %d/%d, want %d", name, len(buf), cap(buf), socksUDPBufferSize)
		}
		pool.Put(bp)
	}
}

func TestSocksUDPPooledBuffersPreserveBehavior(t *testing.T) {
	target, err := wire.NewDomainTarget("pool.example", 5353)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := wire.EncodeTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{65535 - len(addr), 0, 1, 4096, 17} {
		payload := bytes.Repeat([]byte{byte(size)}, size)
		body := append(append([]byte(nil), addr...), payload...)

		control, peer := net.Pipe()
		udp := newTestUDPFlow()
		conn := newSocksAddressedUDPConn(control, udp)
		udp.reads <- append([]byte{0, 0, 0}, body...)
		got := make([]byte, len(body))
		if n, err := conn.Read(got); err != nil || n != len(body) || !bytes.Equal(got, body) {
			t.Fatalf("addressed size %d: Read = %d, %v, %x", size, n, err, got)
		}
		if sent, err := conn.WritePacket(body); !sent || err != nil {
			t.Fatalf("addressed size %d: WritePacket = %v, %v", size, sent, err)
		}
		select {
		case pkt := <-udp.writes:
			if want := append([]byte{0, 0, 0}, body...); !bytes.Equal(pkt, want) {
				t.Fatalf("addressed size %d: relay packet = %x, want %x", size, pkt, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("addressed size %d: relay write missing", size)
		}
		_ = conn.Close()
		_ = peer.Close()

		legacyUDP := newTestUDPFlow()
		legacy := &socksUDPConn{udp: legacyUDP, target: target}
		pkt, err := encodeSocksUDP(target, payload)
		if err != nil {
			t.Fatal(err)
		}
		legacyUDP.reads <- pkt
		gotPayload := make([]byte, len(payload))
		if n, err := legacy.Read(gotPayload); err != nil || n != len(payload) || !bytes.Equal(gotPayload, payload) {
			t.Fatalf("legacy size %d: Read = %d, %v, %x", size, n, err, gotPayload)
		}
		if n, err := legacy.Write(payload); err != nil || n != len(payload) {
			t.Fatalf("legacy size %d: Write = %d, %v", size, n, err)
		}
		select {
		case gotPacket := <-legacyUDP.writes:
			if !bytes.Equal(gotPacket, pkt) {
				t.Fatalf("legacy size %d: relay packet = %x, want %x", size, gotPacket, pkt)
			}
		case <-time.After(time.Second):
			t.Fatalf("legacy size %d: relay write missing", size)
		}
	}
}
