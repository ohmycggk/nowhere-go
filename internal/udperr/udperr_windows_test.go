//go:build windows

package udperr

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
)

func TestIsTransient(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil"},
		{name: "WSAEINTR", err: wsaEINTR, want: true},
		{name: "WSAEWOULDBLOCK", err: wsaEWOULDBLOCK, want: true},
		{name: "WSAECONNREFUSED", err: wsaECONNREFUSED, want: true},
		{name: "WSAECONNRESET", err: wsaECONNRESET, want: true},
		{name: "WSAENETUNREACH", err: wsaENETUNREACH, want: true},
		{name: "WSAEHOSTUNREACH", err: wsaEHOSTUNREACH, want: true},
		{name: "WSAEACCES", err: syscall.WSAEACCES},
		{name: "synthetic EINTR", err: syscall.EINTR},
		{name: "synthetic EAGAIN", err: syscall.EAGAIN},
		{name: "synthetic EWOULDBLOCK", err: syscall.EWOULDBLOCK},
		{name: "synthetic ECONNREFUSED", err: syscall.ECONNREFUSED},
		{name: "synthetic ECONNRESET", err: syscall.ECONNRESET},
		{name: "synthetic ENETUNREACH", err: syscall.ENETUNREACH},
		{name: "synthetic EHOSTUNREACH", err: syscall.EHOSTUNREACH},
		{name: "synthetic EMSGSIZE", err: syscall.EMSGSIZE},
		{name: "other", err: errors.New("other")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsTransient(tc.err); got != tc.want {
				t.Fatalf("IsTransient(%v) = %t, want %t", tc.err, got, tc.want)
			}
			if tc.err != nil {
				wrapped := fmt.Errorf("wrapped: %w", tc.err)
				if got := IsTransient(wrapped); got != tc.want {
					t.Fatalf("IsTransient(%v) = %t, want %t", wrapped, got, tc.want)
				}
			}
		})
	}
}
