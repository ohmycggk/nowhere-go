//go:build linux

package portal

import (
	"fmt"
	"syscall"
	"testing"
)

func TestRetryAcceptLinuxNetworkErrors(t *testing.T) {
	for _, err := range []error{
		syscall.ECONNABORTED,
		syscall.ECONNRESET,
		syscall.EINTR,
		syscall.ENETDOWN,
		syscall.EPROTO,
		syscall.ENOPROTOOPT,
		syscall.EHOSTDOWN,
		syscall.ENONET,
		syscall.EHOSTUNREACH,
		syscall.EOPNOTSUPP,
		syscall.ENETUNREACH,
	} {
		t.Run(fmt.Sprint(err), func(t *testing.T) {
			if !retryAccept(fmt.Errorf("accept: %w", err)) {
				t.Fatalf("retryAccept(%v) = false", err)
			}
		})
	}
}

func TestAcceptResourceExhaustionLinux(t *testing.T) {
	for _, err := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM} {
		if !acceptResourceExhausted(fmt.Errorf("accept: %w", err)) {
			t.Fatalf("acceptResourceExhausted(%v) = false", err)
		}
	}
}
