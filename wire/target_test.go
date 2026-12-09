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

	mappedIPv6 := append([]byte{atypIPv6}, make([]byte, 10)...)
	mappedIPv6 = append(mappedIPv6, 0xff, 0xff, 127, 0, 0, 1, 0x01, 0xbb)

	tests := []struct {
		name  string
		input []byte
	}{
		{name: "unknown address type", input: []byte{0x02, 0, 0, 0, 0, 0, 80}},
		{name: "ipv4 zero port", input: []byte{0x01, 127, 0, 0, 1, 0, 0}},
		{name: "ipv6 zero port", input: ipv6ZeroPort},
		{name: "ipv4 mapped ipv6", input: mappedIPv6},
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
		})
	}
}

func rawDomainTargetForTest(host string, port uint16) []byte {
	out := []byte{atypDomain, byte(len(host))}
	out = append(out, host...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], port)
	return append(out, portBytes[:]...)
}
