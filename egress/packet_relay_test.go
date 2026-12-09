package egress

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/dgram"
	"github.com/ohmycggk/nowhere-go/wire"
)

type consumedDropPeer struct {
	closed    chan struct{}
	dropped   chan struct{}
	closeOnce sync.Once
	dropOnce  sync.Once
}

func newConsumedDropPeer() *consumedDropPeer {
	return &consumedDropPeer{closed: make(chan struct{}), dropped: make(chan struct{})}
}

func (p *consumedDropPeer) Read([]byte) (int, error) {
	<-p.closed
	return 0, net.ErrClosed
}
func (p *consumedDropPeer) Write(b []byte) (int, error) { return len(b), nil }
func (p *consumedDropPeer) WritePacket([]byte) (bool, error) {
	p.dropOnce.Do(func() { close(p.dropped) })
	return false, nil
}
func (p *consumedDropPeer) Close() error {
	p.closeOnce.Do(func() { close(p.closed) })
	return nil
}
func (p *consumedDropPeer) LocalAddr() net.Addr              { return nil }
func (p *consumedDropPeer) RemoteAddr() net.Addr             { return nil }
func (p *consumedDropPeer) SetDeadline(time.Time) error      { return nil }
func (p *consumedDropPeer) SetReadDeadline(time.Time) error  { return nil }
func (p *consumedDropPeer) SetWriteDeadline(time.Time) error { return nil }

func TestRelayConsumedDropDoesNotRefreshIdle(t *testing.T) {
	for _, tc := range []string{"uot", "quic"} {
		t.Run(tc, func(t *testing.T) {
			const idle = 500 * time.Millisecond
			peer := newConsumedDropPeer()
			local, remote := net.Pipe()
			defer remote.Close()
			done := make(chan struct{})
			var flow *dgram.Flow
			if tc == "uot" {
				go func() {
					defer close(done)
					relayUoT(&pipe{Reader: local, write: local, closer: local}, peer, nil, nil, idle)
				}()
			} else {
				router := dgram.NewRouter(&stubQIOConn{max: 1200}, 0)
				flow = router.Register(11)
				go func() {
					defer close(done)
					relayQUIC(router, flow, &pipe{Reader: local, write: local, closer: local}, peer, nil, nil, idle)
				}()
			}
			time.Sleep(300 * time.Millisecond)
			if tc == "uot" {
				if err := wire.WriteUoT(remote, []byte("drop")); err != nil {
					t.Fatal(err)
				}
			} else {
				flow.C <- []byte("drop")
			}
			select {
			case <-peer.dropped:
			case <-time.After(time.Second):
				t.Fatal("relay did not consume the packet")
			}
			select {
			case <-done:
				t.Fatal("relay terminated immediately on a consumed drop")
			default:
			}
			select {
			case <-done:
			case <-time.After(300 * time.Millisecond):
				t.Fatal("consumed drop refreshed the idle timer")
			}
		})
	}
}
