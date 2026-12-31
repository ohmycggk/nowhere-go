package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
)

const (
	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	domainLenMax  = 253
	targetIPv4Len = 1 + 4 + 2
	targetIPv6Len = 1 + 16 + 2
	targetMaxLen  = 1 + 1 + domainLenMax + 2
)

// Target is a SOCKS-shaped destination. Port zero is invalid.
type Target struct {
	Addr netip.Addr
	Host string
	Port uint16
}

// NewIPTarget constructs an IP target. IPv4-mapped IPv6 addresses retain their
// 16-byte IPv6 representation, matching Nowhere's Target codec.
func NewIPTarget(addr netip.Addr, port uint16) (Target, error) {
	if !addr.IsValid() || port == 0 {
		return Target{}, errors.New("nw3: invalid ip target")
	}
	return Target{Addr: addr, Port: port}, nil
}

// NewDomainTarget constructs an ASCII/IDNA domain target.
func NewDomainTarget(host string, port uint16) (Target, error) {
	if err := validateDomain(host); err != nil || port == 0 {
		return Target{}, errors.New("nw3: invalid domain target")
	}
	return Target{Host: host, Port: port}, nil
}

// IsIP reports whether the target is an IP literal.
func (t Target) IsIP() bool { return t.Addr.IsValid() }

// HostPort is the dial address.
func (t Target) HostPort() string {
	host := t.Host
	if t.Addr.IsValid() {
		host = t.Addr.String()
	}
	return net.JoinHostPort(host, strconv.Itoa(int(t.Port)))
}

func (t Target) String() string { return t.HostPort() }

// AppendTarget encodes the target onto dst.
func AppendTarget(dst []byte, t Target) ([]byte, error) {
	if err := t.validate(); err != nil {
		return nil, err
	}
	if t.Addr.Is4() {
		dst = append(dst, atypIPv4)
		ip := t.Addr.As4()
		dst = append(dst, ip[:]...)
	} else if t.Addr.IsValid() {
		dst = append(dst, atypIPv6)
		ip := t.Addr.As16()
		dst = append(dst, ip[:]...)
	} else {
		dst = append(dst, atypDomain, byte(len(t.Host)))
		dst = append(dst, t.Host...)
	}
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], t.Port)
	return append(dst, port[:]...), nil
}

// ReadTarget reads one target from r.
func ReadTarget(r io.Reader) (Target, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return Target{}, err
	}
	switch atyp[0] {
	case atypIPv4:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return Target{}, err
		}
		addr := netip.AddrFrom4([4]byte(buf[:4]))
		return NewIPTarget(addr, binary.BigEndian.Uint16(buf[4:]))
	case atypIPv6:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return Target{}, err
		}
		addr := netip.AddrFrom16([16]byte(buf[:16]))
		return NewIPTarget(addr, binary.BigEndian.Uint16(buf[16:]))
	case atypDomain:
		var nbuf [1]byte
		if _, err := io.ReadFull(r, nbuf[:]); err != nil {
			return Target{}, err
		}
		n := int(nbuf[0])
		if n == 0 || n > domainLenMax {
			return Target{}, errors.New("nw3: invalid domain length")
		}
		var storage [targetMaxLen]byte
		buf := storage[:n+2]
		if _, err := io.ReadFull(r, buf); err != nil {
			return Target{}, err
		}
		port := binary.BigEndian.Uint16(buf[n:])
		if err := validateDomainBytes(buf[:n]); err != nil || port == 0 {
			return Target{}, errors.New("nw3: invalid domain target")
		}
		return Target{Host: string(buf[:n]), Port: port}, nil
	default:
		return Target{}, fmt.Errorf("nw3: unknown address type %d", atyp[0])
	}
}

// DecodeTarget decodes one target prefix and reports how many bytes it consumed.
// Trailing payload is left untouched. Target validation is identical to
// ReadTarget, including nonzero ports. IPv4-mapped IPv6 addresses are valid
// and retain their IPv6 wire representation.
func DecodeTarget(input []byte) (Target, int, error) {
	return decodeTarget(input, false)
}

// ValidTargetPrefix reports whether input starts with a valid encoded Target.
// It performs the same validation as DecodeTarget without allocating an owned
// domain string. Trailing payload is ignored.
func ValidTargetPrefix(input []byte) bool {
	_, _, err := decodeTarget(input, true)
	return err == nil
}

func decodeTarget(input []byte, validateOnly bool) (Target, int, error) {
	if len(input) == 0 {
		return Target{}, 0, errors.New("nw3: missing address type")
	}
	switch input[0] {
	case atypIPv4:
		if len(input) < targetIPv4Len {
			return Target{}, 0, errors.New("nw3: truncated IPv4 target")
		}
		addr := netip.AddrFrom4([4]byte(input[1:5]))
		target, err := NewIPTarget(addr, binary.BigEndian.Uint16(input[5:7]))
		if err != nil {
			return Target{}, 0, err
		}
		return target, targetIPv4Len, nil
	case atypIPv6:
		if len(input) < targetIPv6Len {
			return Target{}, 0, errors.New("nw3: truncated IPv6 target")
		}
		addr := netip.AddrFrom16([16]byte(input[1:17]))
		target, err := NewIPTarget(addr, binary.BigEndian.Uint16(input[17:19]))
		if err != nil {
			return Target{}, 0, err
		}
		return target, targetIPv6Len, nil
	case atypDomain:
		if len(input) < 2 {
			return Target{}, 0, errors.New("nw3: truncated domain length")
		}
		n := int(input[1])
		if n == 0 || n > domainLenMax {
			return Target{}, 0, errors.New("nw3: invalid domain length")
		}
		encodedLen := 1 + 1 + n + 2
		if len(input) < encodedLen {
			return Target{}, 0, errors.New("nw3: truncated domain target")
		}
		host := input[2 : 2+n]
		port := binary.BigEndian.Uint16(input[2+n : encodedLen])
		if err := validateDomainBytes(host); err != nil || port == 0 {
			return Target{}, 0, errors.New("nw3: invalid domain target")
		}
		if validateOnly {
			return Target{}, encodedLen, nil
		}
		target := Target{Host: string(host), Port: port}
		return target, encodedLen, nil
	default:
		return Target{}, 0, fmt.Errorf("nw3: unknown address type %d", input[0])
	}
}

// WriteFlowRequest writes a v3.6 socket-mode FlowStart request. TCP requests
// include Target; UDP socket requests are exactly the single FlowStart byte.
func WriteFlowRequest(w io.Writer, kind FlowKind, target Target) error {
	return WriteFlowRequestWithMode(w, kind, UDPSocket, target)
}

// WriteFlowRequestWithMode writes one FlowStart request. TCP always includes
// Target and ignores mode after validating it. UDP socket mode ignores target;
// UDP target mode preserves the legacy FlowStart || Target request shape.
func WriteFlowRequestWithMode(w io.Writer, kind FlowKind, mode UDPMode, target Target) error {
	if !mode.Valid() {
		return errInvalidUDPMode
	}
	var request []byte
	switch kind {
	case FlowTCP:
		var err error
		request, err = AppendTarget([]byte{byte(FlowTCP)}, target)
		if err != nil {
			return err
		}
	case FlowUDP:
		if mode == UDPSocket {
			request = []byte{byte(FlowUDP)}
			break
		}
		var err error
		request, err = AppendTarget([]byte{byte(FlowUDP)}, target)
		if err != nil {
			return err
		}
	default:
		return errors.New("nw3: invalid FlowStart reserved bits")
	}
	_, err := w.Write(request)
	return err
}

// ReadFlowRequest reads a v3.6 socket-mode FlowStart request. ok is false on a
// clean EOF before FlowStart (QUIC authentication-only stream). UDP socket
// requests return a zero Target without reading ahead.
func ReadFlowRequest(r io.Reader) (FlowKind, Target, bool, error) {
	return ReadFlowRequestWithMode(r, UDPSocket)
}

// ReadFlowRequestWithMode reads one request using the explicit mode. TCP always
// reads Target and ignores mode after validating it. UDP target mode reads the
// legacy Target; UDP socket mode stops after FlowStart.
func ReadFlowRequestWithMode(r io.Reader, mode UDPMode) (FlowKind, Target, bool, error) {
	if !mode.Valid() {
		return 0, Target{}, false, errInvalidUDPMode
	}
	kind, ok, err := ReadFlowStart(r)
	if err != nil || !ok {
		return 0, Target{}, ok, err
	}
	if kind == FlowUDP && mode == UDPSocket {
		return kind, Target{}, true, nil
	}
	target, err := ReadTarget(r)
	if err != nil {
		return 0, Target{}, false, err
	}
	return kind, target, true, nil
}

func (t Target) validate() error {
	if t.Port == 0 {
		return errors.New("nw3: zero target port")
	}
	if t.Addr.IsValid() {
		if t.Host != "" {
			return errors.New("nw3: invalid ip target")
		}
		return nil
	}
	if err := validateDomain(t.Host); err != nil {
		return err
	}
	return nil
}

func validateDomain(host string) error {
	return validateDomainBytes([]byte(host))
}

func validateDomainBytes(host []byte) error {
	if len(host) == 0 || len(host) > domainLenMax {
		return errors.New("nw3: invalid domain length")
	}
	for i := 0; i < len(host); i++ {
		if host[i] > 127 {
			return errors.New("nw3: domain is not ASCII")
		}
	}
	start := 0
	for i := 0; i <= len(host); i++ {
		if i != len(host) && host[i] != '.' {
			continue
		}
		label := host[start:i]
		if len(label) == 0 || len(label) > 63 {
			return errors.New("nw3: invalid DNS label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("nw3: DNS label begins or ends with hyphen")
		}
		for j := 0; j < len(label); j++ {
			c := label[j]
			if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '-' {
				return errors.New("nw3: invalid DNS label bytes")
			}
		}
		start = i + 1
	}
	return nil
}
