package wire

import (
	"errors"
	"fmt"
)

// UDPMode selects the request shape for a UDP Flow.
type UDPMode uint8

const (
	// UDPSocket opens one multi-target UDP association. Its request is only the
	// FlowStart byte, and every datagram body carries Address || Payload.
	UDPSocket UDPMode = iota
	// UDPTarget opens the legacy single-target UDP association. Its request is
	// FlowStart || Target.
	UDPTarget
)

var errInvalidUDPMode = errors.New("udp must be socket or target")

// ParseUDPMode parses a case-sensitive UDP mode option.
func ParseUDPMode(value string) (UDPMode, error) {
	switch value {
	case "socket":
		return UDPSocket, nil
	case "target":
		return UDPTarget, nil
	default:
		return 0, errInvalidUDPMode
	}
}

// String returns the canonical UDP mode option value.
func (m UDPMode) String() string {
	switch m {
	case UDPSocket:
		return "socket"
	case UDPTarget:
		return "target"
	default:
		return fmt.Sprintf("udp(%d)", uint8(m))
	}
}

// Valid reports whether m is a supported UDP mode.
func (m UDPMode) Valid() bool {
	return m == UDPSocket || m == UDPTarget
}
