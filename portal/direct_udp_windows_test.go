//go:build windows

package portal

import (
	"context"
	"net"
	"syscall"
	"testing"
)

func TestDirectUDPIPv6OnlySocketOption(t *testing.T) {
	conn, err := listenDirectUDP(context.Background(), "udp6", &net.UDPAddr{IP: net.IPv6zero})
	if err != nil {
		t.Skipf("IPv6 unavailable: %v", err)
	}
	defer conn.Close()
	raw, err := conn.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var value int
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		value, socketErr = syscall.GetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY)
	}); err != nil {
		t.Fatalf("RawConn.Control: %v", err)
	}
	if socketErr != nil {
		t.Fatalf("getsockopt(IPV6_V6ONLY): %v", socketErr)
	}
	if value != 1 {
		t.Fatalf("IPV6_V6ONLY = %d, want 1", value)
	}
}
