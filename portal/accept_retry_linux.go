//go:build linux

package portal

import (
	"errors"
	"net"
	"syscall"
)

// retryAccept reports errors that can be transient for Accept on Linux. The
// network-stack errors below are not consistently classified by net.Error.
func retryAccept(err error) bool {
	if err == nil {
		return false
	}
	for _, target := range []error{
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
		if errors.Is(err, target) {
			return true
		}
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func acceptResourceExhausted(err error) bool {
	if err == nil {
		return false
	}
	for _, target := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}
