package portal

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestRelayTCPConnectionContextClosesBothSides(t *testing.T) {
	for _, side := range []string{"client", "peer"} {
		t.Run(side, func(t *testing.T) {
			clientLocal, clientRemote := net.Pipe()
			peerLocal, peerRemote := net.Pipe()
			defer clientRemote.Close()
			defer peerRemote.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			client := &pipe{Reader: clientLocal, write: clientLocal, closer: clientLocal}
			peer := &pipe{Reader: peerLocal, write: peerLocal, closer: peerLocal}
			if side == "client" {
				client.connCtx = ctx
			} else {
				peer.connCtx = ctx
			}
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
		})
	}
}
