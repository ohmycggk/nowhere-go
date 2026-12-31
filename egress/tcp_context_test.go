package egress

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestRelayTCPConnectionContextClosesBothSides(t *testing.T) {
	clientLocal, clientRemote := net.Pipe()
	peerLocal, peerRemote := net.Pipe()
	defer clientRemote.Close()
	defer peerRemote.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := &pipe{Reader: clientLocal, write: clientLocal, closer: clientLocal, connCtx: ctx}
	peer := &pipe{Reader: peerLocal, write: peerLocal, closer: peerLocal}
	done := make(chan struct{})
	go func() {
		defer close(done)
		relayTCP(client, peer, nil, nil, 1024)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("TCP relay did not release after QUIC connection context ended")
	}
	if _, err := clientRemote.Read(make([]byte, 1)); err == nil {
		t.Fatal("client side remained open")
	}
	if _, err := peerRemote.Read(make([]byte, 1)); err == nil {
		t.Fatal("peer side remained open")
	}
}
