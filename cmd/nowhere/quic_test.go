package main

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/ohmycggk/nowhere-go/wire"
	"github.com/quic-go/quic-go"
)

// TestNW3QuicConfigMorphMtu pins the Morph path-MTU policy: the 12-byte nonce
// sits below QUIC, so the packet size stays at the QUIC minimum instead of
// probing the path MTU and overshooting by the nonce.
func TestNW3QuicConfigMorphMtu(t *testing.T) {
	plain := nw3QuicConfig(0, testProfile(), nil, false)
	if plain.DisablePathMTUDiscovery || plain.InitialPacketSize != 0 {
		t.Fatalf("plain QUIC config changed MTU policy: %+v", plain)
	}
	morph := nw3QuicConfig(0, testProfile(), nil, true)
	if !morph.DisablePathMTUDiscovery || morph.InitialPacketSize != 1200 {
		t.Fatalf("morph QUIC config = PMTUD disabled %v, initial packet %d; want true/1200",
			morph.DisablePathMTUDiscovery, morph.InitialPacketSize)
	}
}

func TestNW3DatagramTooLargeErrorUpdatesLimitAndDrops(t *testing.T) {
	var maxData atomic.Int64
	err := classifyDatagramError(
		fmt.Errorf("send: %w", &quic.DatagramTooLargeError{MaxDatagramPayloadSize: 1100}),
		&maxData,
	)
	if !errors.Is(err, wire.ErrDatagramTooLarge) {
		t.Fatalf("too-large error = %v, want wire.ErrDatagramTooLarge", err)
	}
	if got := maxData.Load(); got != 1100 {
		t.Fatalf("max datagram payload = %d, want 1100", got)
	}
}

func TestNW3DatagramErrorPreservesOtherFailures(t *testing.T) {
	var maxData atomic.Int64
	transportErr := errors.New("transport failed")
	maxData.Store(1200)
	if err := classifyDatagramError(transportErr, &maxData); err != transportErr {
		t.Fatalf("transport error = %v, want original %v", err, transportErr)
	}
	if got := maxData.Load(); got != 1200 {
		t.Fatalf("max datagram payload changed to %d, want 1200", got)
	}
}
