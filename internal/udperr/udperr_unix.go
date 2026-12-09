//go:build unix

// Package udperr classifies transient datagram packet errors.
package udperr

import (
	"errors"
	"syscall"
)

// IsTransient reports whether err is a transient UDP packet error that should
// be ignored without failing the socket.
func IsTransient(err error) bool {
	return errors.Is(err, syscall.EINTR) ||
		errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EWOULDBLOCK) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH)
}
