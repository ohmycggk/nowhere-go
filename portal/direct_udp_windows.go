//go:build windows

package portal

import (
	"context"
	"net"
	"syscall"
)

func listenDirectUDP(ctx context.Context, network string, addr *net.UDPAddr) (net.PacketConn, error) {
	listenConfig := &net.ListenConfig{}
	if network == "udp6" {
		listenConfig.Control = func(_, _ string, raw syscall.RawConn) error {
			var socketErr error
			if err := raw.Control(func(fd uintptr) {
				socketErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1)
			}); err != nil {
				return err
			}
			return socketErr
		}
	}
	return listenConfig.ListenPacket(ctx, network, addr.String())
}
