//go:build unix && !linux

package portal

import (
	"fmt"
	"syscall"
	"testing"
)

func TestRetryAcceptUnixNetworkErrors(t *testing.T) {
	for _, err := range []error{
		syscall.ECONNABORTED,
		syscall.ECONNRESET,
		syscall.EINTR,
	} {
		t.Run(fmt.Sprint(err), func(t *testing.T) {
			if !retryAccept(fmt.Errorf("accept: %w", err)) {
				t.Fatalf("retryAccept(%v) = false", err)
			}
		})
	}
}

func TestAcceptResourceExhaustionUnix(t *testing.T) {
	for _, err := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM} {
		if !acceptResourceExhausted(fmt.Errorf("accept: %w", err)) {
			t.Fatalf("acceptResourceExhausted(%v) = false", err)
		}
	}
}
