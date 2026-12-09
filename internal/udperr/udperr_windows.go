//go:build windows

// Package udperr classifies transient datagram packet errors.
package udperr

import (
	"errors"
	"syscall"
)

// Winsock datagram error codes. Package syscall does not expose most of these
// constants on Windows, so keep the explicit WSA* values here.
const (
	wsaEINTR        syscall.Errno = 10004 // WSAEINTR
	wsaEWOULDBLOCK  syscall.Errno = 10035 // WSAEWOULDBLOCK
	wsaENETUNREACH  syscall.Errno = 10051 // WSAENETUNREACH
	wsaECONNRESET   syscall.Errno = 10054 // WSAECONNRESET
	wsaECONNREFUSED syscall.Errno = 10061 // WSAECONNREFUSED
	wsaEHOSTUNREACH syscall.Errno = 10065 // WSAEHOSTUNREACH
)

// IsTransient reports whether err is a transient Winsock datagram packet error
// that should be ignored without failing the socket.
func IsTransient(err error) bool {
	return errors.Is(err, wsaEINTR) ||
		errors.Is(err, wsaEWOULDBLOCK) ||
		errors.Is(err, wsaECONNREFUSED) ||
		errors.Is(err, wsaECONNRESET) ||
		errors.Is(err, wsaENETUNREACH) ||
		errors.Is(err, wsaEHOSTUNREACH)
}
