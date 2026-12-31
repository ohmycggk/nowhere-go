//go:build windows

package portal

import (
	"errors"
	"net"
	"syscall"
)

// retryAccept reports transient Accept failures using Windows socket errno
// values and network timeouts.
func retryAccept(err error) bool {
	if err == nil {
		return false
	}
	for _, target := range []error{
		syscall.Errno(10053), // WSAECONNABORTED
		syscall.Errno(10054), // WSAECONNRESET
		syscall.Errno(10004), // WSAEINTR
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
	// Windows WSAEMFILE (10024) and WSAENOBUFS (10055). These errno values are
	// outside the portable Unix errno range and cannot match there.
	return errors.Is(err, syscall.Errno(10024)) || errors.Is(err, syscall.Errno(10055))
}
