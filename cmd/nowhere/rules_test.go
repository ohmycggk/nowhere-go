package main

import (
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ohmycggk/nowhere-go/morph"
	"github.com/ohmycggk/nowhere-go/runtime"
	nw3wire "github.com/ohmycggk/nowhere-go/wire"
)

func TestValidateListenerKey(t *testing.T) {
	const rule = "shared key must be 32\u201364 lowercase hexadecimal characters; use nowhere generate-key"
	ok := []string{
		strings.Repeat("a", 32),
		strings.Repeat("0", 33), // odd length accepted
		strings.Repeat("f", 64),
		strings.Repeat("0123456789abcdef", 4), // 64 chars
	}
	for _, k := range ok {
		if err := validateListenerKey(k); err != nil {
			t.Fatalf("valid key %q rejected: %v", k, err)
		}
	}
	bad := []string{
		strings.Repeat("a", 31),                                 // too short
		strings.Repeat("a", 65),                                 // too long
		strings.Repeat("A", 32),                                 // uppercase
		"g" + strings.Repeat("a", 31),                           // non-hex
		" " + strings.Repeat("a", 32),                           // leading whitespace
		strings.Repeat("a", 32) + " ",                           // trailing whitespace
		strings.Repeat("a", 16) + " " + strings.Repeat("a", 15), // embedded whitespace
		"%25" + strings.Repeat("a", 30),                         // double-percent-encoding leaves a '%'
	}
	for _, k := range bad {
		err := validateListenerKey(k)
		if err == nil {
			t.Fatalf("invalid key %q accepted", k)
		}
		if err.Error() != rule {
			t.Fatalf("key %q error = %q, want %q", k, err.Error(), rule)
		}
	}
}

func TestPortalListenerKeyRuleMessage(t *testing.T) {
	_, err := parseCommandURL("portal://secret@:2000")
	if err == nil {
		t.Fatal("short portal key accepted")
	}
	want := "Portal listener: shared key must be 32\u201364 lowercase hexadecimal characters; use nowhere generate-key"
	if err.Error() != want {
		t.Fatalf("got %q want %q", err.Error(), want)
	}
}

func TestParseLogLevelRejectsEvent(t *testing.T) {
	_, err := parseLogLevel("event")
	if err == nil {
		t.Fatal("log=event accepted")
	}
	want := `log must be none, debug, info, warn, or error; found "event"`
	if err.Error() != want {
		t.Fatalf("got %q want %q", err.Error(), want)
	}
	for _, lvl := range []string{"none", "debug", "info", "warn", "error"} {
		if _, err := parseLogLevel(lvl); err != nil {
			t.Fatalf("level %q rejected: %v", lvl, err)
		}
	}
}

func TestEndpointSanitizedMessages(t *testing.T) {
	u, err := url.Parse("vector://x@[::1]/tcp4:2000")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseServiceEndpoint(u, false, "Vector endpoint"); err == nil || !strings.Contains(err.Error(), "address family does not match host") {
		t.Fatalf("family mismatch = %v", err)
	} else if strings.Contains(err.Error(), "::1") {
		t.Fatalf("family error echoes host: %v", err)
	}

	u, err = url.Parse("vector://x@host/sctp:2000")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseServiceEndpoint(u, false, "Vector endpoint"); err == nil ||
		err.Error() != "Vector endpoint: unknown carrier; expected tcp, tcp4, tcp6, udp, udp4, or udp6" {
		t.Fatalf("unknown carrier = %v", err)
	}
}

func TestFingerprintShareLinkRejections(t *testing.T) {
	if err := runFingerprint("portal://" + testListenerKey + "@relay.example:2000"); err == nil ||
		err.Error() != "fingerprint requires a nowhere:// share link" {
		t.Fatalf("non-nowhere scheme = %v", err)
	}
	if err := runFingerprint("nowhere://" + testListenerKey + "@relay.example/udp:2000"); err == nil ||
		err.Error() != "fingerprint requires a TCP carrier in the Nowhere share link" {
		t.Fatalf("no tcp carrier = %v", err)
	}
	if err := runFingerprint("nowhere://" + testListenerKey + "@relay.example/tcp4:2000"); err == nil ||
		err.Error() != "Nowhere share-link carrier paths support only tcp and udp" {
		t.Fatalf("r4 suffix = %v", err)
	}
	if err := runFingerprint("nowhere://shortkey@relay.example:2000?morph=1"); err == nil {
		t.Fatal("short nw3 key accepted on fingerprint")
	}
	if err := runFingerprint("nowhere://" + testListenerKey + ":pass@relay.example:2000?morph=1"); err == nil {
		t.Fatal("password accepted on nw3 fingerprint")
	}
	if err := runFingerprint("nowhere://" + testListenerKey + "@relay.example:2000?morph=2&grade=core"); err == nil ||
		err.Error() != "morph must be 0 or 1" {
		t.Fatalf("invalid morph = %v", err)
	}
	if err := runFingerprint("nowhere://" + testListenerKey + "@relay.example:2000?morph=0&grade=bad"); err == nil ||
		err.Error() != "grade must be full or core" {
		t.Fatalf("invalid grade = %v", err)
	}
	if err := runFingerprint("nowhere://" + testListenerKey + "@relay.example:2000?morph=0&cipher=AES"); err == nil ||
		err.Error() != "cipher must be chacha or aes" {
		t.Fatalf("invalid cipher = %v", err)
	}
	if err := runFingerprint("nowhere://" + testListenerKey + "@relay.example:2000?net=quic&morph=1"); err == nil ||
		err.Error() != "share link net must be tcp or udp" {
		t.Fatalf("invalid net = %v", err)
	}
	t.Setenv("NOW_MORPH_TCP_PRELUDE", "bad")
	if err := runFingerprint("nowhere://" + testListenerKey + "@relay.example:2000?net=udp&morph=1&grade=core"); err == nil ||
		!strings.Contains(err.Error(), "NOW_MORPH_TCP_PRELUDE") {
		t.Fatalf("invalid tcp prelude on fingerprint = %v", err)
	}
}

func TestFingerprintShareLinkDefaults(t *testing.T) {
	for _, query := range []string{"", "?net=udp", "?udp=target", "?udp=%ZZ", "?morph=0&morph=%ZZ"} {
		link, err := parseFingerprintShareLink("nowhere://" + testListenerKey + "@relay.example:2000" + query)
		if err != nil {
			t.Fatalf("query %q rejected: %v", query, err)
		}
		if !link.nw3 || !link.endpoint.hasTCP() || link.grade != morph.GradeCore || link.cipher != morph.CipherAES {
			t.Fatalf("query %q defaults = %+v", query, link)
		}
		wantMorph := query != "?morph=0&morph=%ZZ"
		if link.morph != wantMorph {
			t.Fatalf("query %q morph = %v, want %v", query, link.morph, wantMorph)
		}
	}
}

func TestFingerprintNW2ShareLinkMorphDefault(t *testing.T) {
	for _, tc := range []struct {
		query string
		want  bool
	}{
		{query: "?up=tcp", want: false},
		{query: "?up=tcp&morph=0", want: false},
		{query: "?up=tcp&morph=1", want: true},
	} {
		link, err := parseFingerprintShareLink("nowhere://" + testListenerKey + "@relay.example:2000" + tc.query)
		if err != nil {
			t.Fatalf("query %q rejected: %v", tc.query, err)
		}
		if link.nw3 || !link.endpoint.hasTCP() || link.morph != tc.want {
			t.Fatalf("query %q link = %+v, want nw2 TCP morph=%v", tc.query, link, tc.want)
		}
	}
}

func TestNW3UDPQueryParsing(t *testing.T) {
	key := "0123456789abcdef0123456789abcdef"
	for _, scheme := range []string{"portal", "vector", "egress"} {
		t.Run(scheme, func(t *testing.T) {
			base := scheme + "://" + key + "@127.0.0.1:2000"
			if scheme == "vector" {
				base += "?in=127.0.0.1:1080"
			}
			sep := "?"
			if scheme == "vector" {
				sep = "&"
			}
			cfg, err := parseNW3(base+sep+"udp=target&udp=%ZZ", true)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.udp != nw3wire.UDPTarget {
				t.Fatalf("udp = %v, want target", cfg.udp)
			}
			cfg, err = parseNW3(base+sep+"udp=socket&udp=target", true)
			if err != nil || cfg.udp != nw3wire.UDPSocket {
				t.Fatalf("first duplicate cfg=%+v err=%v", cfg, err)
			}
			for _, value := range []string{"", "quic", "Socket"} {
				if _, err := parseNW3(base+sep+"udp="+value, true); err == nil || err.Error() != "udp must be socket or target" {
					t.Fatalf("udp=%q error = %v", value, err)
				}
			}
			if _, err := parseNW3(base+sep+"udp=%ZZ", true); err == nil {
				t.Fatal("invalid udp percent encoding accepted")
			}
		})
	}
	if _, err := urlEdition("vector://" + key + "@127.0.0.1:2000?udp=socket"); err != nil {
		t.Fatalf("udp did not select nw3: %v", err)
	}
	if _, err := urlEdition("vector://" + key + "@127.0.0.1:2000?up=tcp&udp=socket"); err == nil {
		t.Fatal("nw2 and udp mixed options accepted")
	}
}

func TestNW3DirectRuntimeAndSourcePolicy(t *testing.T) {
	rt := runtime.Settings{TCPDialTimeout: 7 * time.Second, UDPDialTimeout: 9 * time.Second}
	v4 := net.ParseIP("192.0.2.10")
	v6 := net.ParseIP("2001:db8::10")
	for _, tc := range []struct {
		name     string
		policy   dialPolicy
		source4  net.IP
		source6  net.IP
		disable4 bool
		disable6 bool
	}{
		{name: "auto", policy: dialPolicy{mode: dialLegacy}},
		{name: "legacy v4", policy: dialPolicy{mode: dialLegacy, legacy: v4}, source4: v4, disable6: true},
		{name: "legacy v6", policy: dialPolicy{mode: dialLegacy, legacy: v6}, source6: v6, disable4: true},
		{name: "dual", policy: dialPolicy{mode: dialDualStack, v4: v4, v6: v6}, source4: v4, source6: v6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			direct := nw3Direct(tc.policy, rt)
			if direct.TCPDialTimeout != rt.TCPDialTimeout || direct.UDPDialTimeout != rt.UDPDialTimeout {
				t.Fatalf("timeouts = %v/%v", direct.TCPDialTimeout, direct.UDPDialTimeout)
			}
			if !direct.SourceAddr4.Equal(tc.source4) || !direct.SourceAddr6.Equal(tc.source6) ||
				direct.DisableIPv4 != tc.disable4 || direct.DisableIPv6 != tc.disable6 {
				t.Fatalf("direct = %+v", direct)
			}
		})
	}
}

func TestParseProbeTarget(t *testing.T) {
	if _, err := parseProbeTarget("example.com"); err == nil {
		t.Fatal("bare host accepted")
	}
	if _, err := parseProbeTarget("example.com:0"); err == nil {
		t.Fatal("port 0 accepted")
	}
	target, err := parseProbeTarget("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if target.Type != 0x03 || target.Port != 443 {
		t.Fatalf("target %+v", target)
	}
}
