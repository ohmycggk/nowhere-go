package wire

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

type wireTargetFixture struct {
	name   string
	target Target
	wire   []byte
}

func wireTargetFixtures(t *testing.T) []wireTargetFixture {
	t.Helper()
	ipv4, err := NewIPTarget(netip.MustParseAddr("192.0.2.1"), 443)
	if err != nil {
		t.Fatal(err)
	}
	ipv6, err := NewIPTarget(netip.MustParseAddr("2001:db8::1"), 53)
	if err != nil {
		t.Fatal(err)
	}
	mapped, err := NewIPTarget(netip.MustParseAddr("::ffff:192.0.2.1"), 443)
	if err != nil {
		t.Fatal(err)
	}
	domain, err := NewDomainTarget("xn--bcher-kva.example", 8080)
	if err != nil {
		t.Fatal(err)
	}
	domainWire := append([]byte{0x03, 0x15}, []byte("xn--bcher-kva.example")...)
	domainWire = append(domainWire, 0x1f, 0x90)
	return []wireTargetFixture{
		{
			name:   "ipv4",
			target: ipv4,
			wire:   []byte{0x01, 192, 0, 2, 1, 0x01, 0xbb},
		},
		{
			name:   "ipv6",
			target: ipv6,
			wire: []byte{
				0x04,
				0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
				0x00, 0x35,
			},
		},
		{
			name:   "ipv4 mapped ipv6",
			target: mapped,
			wire: []byte{
				0x04,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0xff, 0xff, 192, 0, 2, 1,
				0x01, 0xbb,
			},
		},
		{
			name:   "domain",
			target: domain,
			wire:   domainWire,
		},
	}
}

func TestV361TargetExactBytesAndDecodeTrailingPayload(t *testing.T) {
	for _, tt := range wireTargetFixtures(t) {
		t.Run(tt.name, func(t *testing.T) {
			encoded, err := AppendTarget(nil, tt.target)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(encoded, tt.wire) {
				t.Fatalf("AppendTarget = %x, want %x", encoded, tt.wire)
			}

			payload := []byte{0xde, 0xad, 0xbe, 0xef}
			input := append(append([]byte(nil), encoded...), payload...)
			decoded, consumed, err := DecodeTarget(input)
			if err != nil {
				t.Fatal(err)
			}
			if decoded != tt.target {
				t.Fatalf("DecodeTarget = %+v, want %+v", decoded, tt.target)
			}
			if consumed != len(encoded) {
				t.Fatalf("consumed = %d, want %d", consumed, len(encoded))
			}
			if !bytes.Equal(input[consumed:], payload) {
				t.Fatalf("trailing payload = %x, want %x", input[consumed:], payload)
			}
			if !ValidTargetPrefix(input) {
				t.Fatal("ValidTargetPrefix rejected a valid target with trailing payload")
			}

			stream := bytes.NewReader(input)
			streamTarget, err := ReadTarget(stream)
			if err != nil {
				t.Fatal(err)
			}
			if streamTarget != tt.target || stream.Len() != len(payload) {
				t.Fatalf("ReadTarget = %+v with %d trailing bytes", streamTarget, stream.Len())
			}
		})
	}
}

func TestV361DecodeTargetRejectsEveryTruncatedPrefix(t *testing.T) {
	for _, tt := range wireTargetFixtures(t) {
		t.Run(tt.name, func(t *testing.T) {
			for n := 0; n < len(tt.wire); n++ {
				if _, consumed, err := DecodeTarget(tt.wire[:n]); err == nil || consumed != 0 {
					t.Fatalf("DecodeTarget(%x) = consumed %d, error %v; want rejection", tt.wire[:n], consumed, err)
				}
				if ValidTargetPrefix(tt.wire[:n]) {
					t.Fatalf("ValidTargetPrefix accepted truncated prefix %x", tt.wire[:n])
				}
			}
		})
	}
}

func TestV361TargetMaximumDomainLength(t *testing.T) {
	host := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	if len(host) != 253 {
		t.Fatalf("test host length = %d, want 253", len(host))
	}
	target, err := NewDomainTarget(host, 65535)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := AppendTarget(nil, target)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) != 257 || encoded[0] != atypDomain || encoded[1] != 253 {
		t.Fatalf("maximum domain encoding length/header = %d/%x", len(encoded), encoded[:2])
	}
	decoded, consumed, err := DecodeTarget(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded != target || consumed != len(encoded) {
		t.Fatalf("maximum domain decode = %+v, consumed %d", decoded, consumed)
	}
	if !ValidTargetPrefix(encoded) {
		t.Fatal("ValidTargetPrefix rejected a maximum-length domain")
	}

	tooLong := host + "e"
	if _, err := NewDomainTarget(tooLong, 1); err == nil {
		t.Fatal("NewDomainTarget accepted a 254-byte domain")
	}
	raw := append([]byte{atypDomain, 254}, []byte(tooLong)...)
	raw = append(raw, 0, 1)
	if _, consumed, err := DecodeTarget(raw); err == nil || consumed != 0 {
		t.Fatalf("DecodeTarget accepted a 254-byte domain: consumed %d, error %v", consumed, err)
	}
}

func TestV361DecodeTargetRejectsInvalidTargets(t *testing.T) {
	ipv6ZeroPort := make([]byte, targetIPv6Len)
	ipv6ZeroPort[0] = atypIPv6
	ipv6ZeroPort[1] = 0x20

	mappedZeroPort := append([]byte{atypIPv6}, make([]byte, 10)...)
	mappedZeroPort = append(mappedZeroPort, 0xff, 0xff, 127, 0, 0, 1, 0, 0)

	tests := []struct {
		name  string
		input []byte
	}{
		{name: "unknown address type", input: []byte{0x02, 0, 0, 0, 0, 0, 80}},
		{name: "ipv4 zero port", input: []byte{0x01, 127, 0, 0, 1, 0, 0}},
		{name: "ipv6 zero port", input: ipv6ZeroPort},
		{name: "ipv4 mapped ipv6 zero port", input: mappedZeroPort},
		{name: "domain zero port", input: rawDomainTargetForTest("a", 0)},
		{name: "empty domain", input: rawDomainTargetForTest("", 80)},
		{name: "domain too long", input: rawDomainTargetForTest(strings.Repeat("a", 254), 80)},
		{name: "non ascii domain", input: rawDomainTargetForTest("b\xfccher.example", 80)},
		{name: "empty label", input: rawDomainTargetForTest("bad..example", 80)},
		{name: "leading hyphen", input: rawDomainTargetForTest("-bad.example", 80)},
		{name: "trailing hyphen", input: rawDomainTargetForTest("bad-.example", 80)},
		{name: "label too long", input: rawDomainTargetForTest(strings.Repeat("a", 64)+".example", 80)},
		{name: "invalid label byte", input: rawDomainTargetForTest("bad_host.example", 80)},
		{name: "trailing dot", input: rawDomainTargetForTest("example.com.", 80)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, consumed, err := DecodeTarget(tt.input); err == nil || consumed != 0 {
				t.Fatalf("DecodeTarget(%x) = consumed %d, error %v; want rejection", tt.input, consumed, err)
			}
			if ValidTargetPrefix(tt.input) {
				t.Fatal("ValidTargetPrefix accepted an invalid target")
			}
		})
	}
}

func TestV361IPv4MappedIPv6Target(t *testing.T) {
	addr := netip.MustParseAddr("::ffff:192.0.2.1")
	target, err := NewIPTarget(addr, 443)
	if err != nil {
		t.Fatal(err)
	}
	if !target.Addr.Is4In6() {
		t.Fatal("NewIPTarget did not preserve the IPv4-mapped IPv6 representation")
	}
	encoded, err := AppendTarget(nil, target)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) != targetIPv6Len || encoded[0] != atypIPv6 {
		t.Fatalf("mapped encoding = %x, want ATYP_IPV6 with %d bytes", encoded, targetIPv6Len)
	}
	payload := []byte{0xde, 0xad, 0xbe, 0xef}
	input := append(append([]byte(nil), encoded...), payload...)
	decoded, consumed, err := DecodeTarget(input)
	if err != nil || decoded != target || consumed != len(encoded) {
		t.Fatalf("DecodeTarget = %+v, %d, %v; want %+v, %d, nil", decoded, consumed, err, target, len(encoded))
	}
	if !bytes.Equal(input[consumed:], payload) || !ValidTargetPrefix(input) {
		t.Fatal("mapped target trailing payload or prefix validation failed")
	}
	stream := bytes.NewReader(input)
	streamTarget, err := ReadTarget(stream)
	if err != nil || streamTarget != target || stream.Len() != len(payload) {
		t.Fatalf("ReadTarget = %+v, %v with %d trailing bytes", streamTarget, err, stream.Len())
	}
	if _, err := NewIPTarget(addr, 0); err == nil {
		t.Fatal("NewIPTarget accepted a mapped address with zero port")
	}
	zeroPort := append([]byte(nil), encoded...)
	zeroPort[len(zeroPort)-2], zeroPort[len(zeroPort)-1] = 0, 0
	if _, consumed, err := DecodeTarget(zeroPort); err == nil || consumed != 0 || ValidTargetPrefix(zeroPort) {
		t.Fatalf("DecodeTarget accepted mapped zero port: consumed %d, error %v", consumed, err)
	}
	if _, err := ReadTarget(bytes.NewReader(zeroPort)); err == nil {
		t.Fatal("ReadTarget accepted a mapped address with zero port")
	}
	if _, err := AppendTarget(nil, Target{Addr: addr, Port: 0}); err == nil {
		t.Fatal("AppendTarget accepted a mapped address with zero port")
	}
}

func TestV361ValidTargetPrefixMatchesDecodeTarget(t *testing.T) {
	for _, tt := range wireTargetFixtures(t) {
		input := append(append([]byte(nil), tt.wire...), 0xde, 0xad)
		if !ValidTargetPrefix(input) {
			t.Fatalf("%s: ValidTargetPrefix rejected valid target", tt.name)
		}
		for n := 0; n < len(tt.wire); n++ {
			if ValidTargetPrefix(tt.wire[:n]) {
				t.Fatalf("%s: ValidTargetPrefix accepted truncation %d", tt.name, n)
			}
		}
	}
	if ValidTargetPrefix(nil) {
		t.Fatal("ValidTargetPrefix accepted empty input")
	}
}

func TestV361ValidTargetPrefixDoesNotAllocate(t *testing.T) {
	domain := rawDomainTargetForTest("xn--bcher-kva.example", 8080)
	ipv4 := []byte{atypIPv4, 192, 0, 2, 1, 0x01, 0xbb}
	ipv6 := make([]byte, targetIPv6Len)
	ipv6[0], ipv6[1], ipv6[17] = atypIPv6, 0x20, 1
	mappedAddr := netip.MustParseAddr("::ffff:192.0.2.1").As16()
	mapped := append([]byte{atypIPv6}, mappedAddr[:]...)
	mapped = append(mapped, 0x01, 0xbb)
	for name, input := range map[string][]byte{"domain": domain, "ipv4": ipv4, "ipv6": ipv6, "mapped": mapped} {
		t.Run(name, func(t *testing.T) {
			allocs := testing.AllocsPerRun(100, func() {
				if !ValidTargetPrefix(input) {
					t.Fatal("ValidTargetPrefix rejected valid target")
				}
			})
			if allocs != 0 {
				t.Fatalf("ValidTargetPrefix allocated %v times, want 0", allocs)
			}
		})
	}
}

func TestV361DecodedDomainOwnsItsHost(t *testing.T) {
	input := rawDomainTargetForTest("example.com", 443)
	target, _, err := DecodeTarget(input)
	if err != nil {
		t.Fatal(err)
	}
	for i := 2; i < len(input)-2; i++ {
		input[i] = 'x'
	}
	if target.Host != "example.com" {
		t.Fatalf("decoded host changed with input: %q", target.Host)
	}
}

func rawDomainTargetForTest(host string, port uint16) []byte {
	out := []byte{atypDomain, byte(len(host))}
	out = append(out, host...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], port)
	return append(out, portBytes[:]...)
}
