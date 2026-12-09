//go:build unix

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
		{name: "EINTR", err: syscall.EINTR, want: true},
		{name: "EAGAIN", err: syscall.EAGAIN, want: true},
		{name: "EWOULDBLOCK", err: syscall.EWOULDBLOCK, want: true},
		{name: "ECONNREFUSED", err: syscall.ECONNREFUSED, want: true},
		{name: "ECONNRESET", err: syscall.ECONNRESET, want: true},
		{name: "ENETUNREACH", err: syscall.ENETUNREACH, want: true},
		{name: "EHOSTUNREACH", err: syscall.EHOSTUNREACH, want: true},
		{name: "EACCES", err: syscall.EACCES},
		{name: "EPERM", err: syscall.EPERM},
		{name: "EMSGSIZE", err: syscall.EMSGSIZE},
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
