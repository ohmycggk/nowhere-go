package wire

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestV361WriteFlowRequestDefaultTCPExactAndReadLeavesPayload(t *testing.T) {
	target := wireTargetFixtures(t)[0]
	want := append([]byte{0x00}, target.wire...)
	var out bytes.Buffer
	if err := WriteFlowRequest(&out, FlowTCP, target.target); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("TCP request = %x, want %x", out.Bytes(), want)
	}

	payload := []byte("initial payload")
	input := bytes.NewReader(append(append([]byte(nil), want...), payload...))
	kind, got, ok, err := ReadFlowRequest(input)
	if err != nil || !ok || kind != FlowTCP || got != target.target {
		t.Fatalf("ReadFlowRequest = %v, %+v, %v, %v", kind, got, ok, err)
	}
	remaining, _ := io.ReadAll(input)
	if !bytes.Equal(remaining, payload) {
		t.Fatalf("remaining payload = %q, want %q", remaining, payload)
	}
}

func TestV361WriteFlowRequestDefaultUDPSocketExactAndReadHasNoLookahead(t *testing.T) {
	target := wireTargetFixtures(t)[2]
	var out bytes.Buffer
	if err := WriteFlowRequest(&out, FlowUDP, target.target); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), []byte{0x01}) {
		t.Fatalf("UDP socket request = %x, want 01", out.Bytes())
	}

	trailing := append(append([]byte(nil), target.wire...), []byte("payload")...)
	input := bytes.NewReader(append([]byte{0x01}, trailing...))
	kind, got, ok, err := ReadFlowRequest(input)
	if err != nil || !ok || kind != FlowUDP || got != (Target{}) {
		t.Fatalf("ReadFlowRequest = %v, %+v, %v, %v", kind, got, ok, err)
	}
	remaining, _ := io.ReadAll(input)
	if !bytes.Equal(remaining, trailing) {
		t.Fatalf("UDP socket request consumed trailing bytes: %x", remaining)
	}
}

func TestV361FlowRequestWithModeExactBytesAndTargetCompatibility(t *testing.T) {
	for _, tt := range wireTargetFixtures(t) {
		t.Run(tt.name, func(t *testing.T) {
			for _, mode := range []UDPMode{UDPSocket, UDPTarget} {
				want := append([]byte{0x00}, tt.wire...)
				var out bytes.Buffer
				if err := WriteFlowRequestWithMode(&out, FlowTCP, mode, tt.target); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(out.Bytes(), want) {
					t.Fatalf("TCP/%v request = %x, want %x", mode, out.Bytes(), want)
				}
				kind, got, ok, err := ReadFlowRequestWithMode(bytes.NewReader(want), mode)
				if err != nil || !ok || kind != FlowTCP || got != tt.target {
					t.Fatalf("TCP/%v read = %v, %+v, %v, %v", mode, kind, got, ok, err)
				}
			}

			want := append([]byte{0x01}, tt.wire...)
			var out bytes.Buffer
			if err := WriteFlowRequestWithMode(&out, FlowUDP, UDPTarget, tt.target); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out.Bytes(), want) {
				t.Fatalf("UDP target request = %x, want %x", out.Bytes(), want)
			}
			payload := []byte("payload")
			input := bytes.NewReader(append(append([]byte(nil), want...), payload...))
			kind, got, ok, err := ReadFlowRequestWithMode(input, UDPTarget)
			if err != nil || !ok || kind != FlowUDP || got != tt.target {
				t.Fatalf("UDP target read = %v, %+v, %v, %v", kind, got, ok, err)
			}
			remaining, _ := io.ReadAll(input)
			if !bytes.Equal(remaining, payload) {
				t.Fatalf("UDP target remaining payload = %q, want %q", remaining, payload)
			}
		})
	}
}

func TestV361UDPSocketModeIgnoresTarget(t *testing.T) {
	invalid := []Target{
		{},
		{Host: "bad_host", Port: 80},
		{Addr: wireTargetFixtures(t)[0].target.Addr, Port: 0},
	}
	for _, target := range invalid {
		var out bytes.Buffer
		if err := WriteFlowRequest(&out, FlowUDP, target); err != nil {
			t.Fatalf("default socket write with %+v: %v", target, err)
		}
		if !bytes.Equal(out.Bytes(), []byte{0x01}) {
			t.Fatalf("default socket request with %+v = %x", target, out.Bytes())
		}
		out.Reset()
		if err := WriteFlowRequestWithMode(&out, FlowUDP, UDPSocket, target); err != nil {
			t.Fatalf("socket write with %+v: %v", target, err)
		}
		if !bytes.Equal(out.Bytes(), []byte{0x01}) {
			t.Fatalf("socket request with %+v = %x", target, out.Bytes())
		}
	}
}

func TestV361FlowRequestRejectsInvalidModeWithoutIO(t *testing.T) {
	const invalidModeError = "udp must be socket or target"
	for _, kind := range []FlowKind{FlowTCP, FlowUDP} {
		var out bytes.Buffer
		err := WriteFlowRequestWithMode(&out, kind, UDPMode(2), wireTargetFixtures(t)[0].target)
		if err == nil || err.Error() != invalidModeError {
			t.Fatalf("kind %v invalid mode write error = %v", kind, err)
		}
		if out.Len() != 0 {
			t.Fatalf("kind %v invalid mode wrote %x", kind, out.Bytes())
		}

		input := bytes.NewReader([]byte{0x01, 0xaa, 0xbb})
		gotKind, target, ok, err := ReadFlowRequestWithMode(input, UDPMode(2))
		if err == nil || err.Error() != invalidModeError || ok || gotKind != 0 || target != (Target{}) {
			t.Fatalf("kind %v invalid mode read = %v, %+v, %v, %v", kind, gotKind, target, ok, err)
		}
		if input.Len() != 3 {
			t.Fatalf("kind %v invalid mode read consumed %d bytes", kind, 3-input.Len())
		}
	}
}

func TestV361FlowRequestRejectsInvalidKindAndTargetWithoutPartialWrite(t *testing.T) {
	var out bytes.Buffer
	if err := WriteFlowRequestWithMode(&out, FlowKind(2), UDPSocket, wireTargetFixtures(t)[0].target); err == nil {
		t.Fatal("invalid FlowKind was accepted")
	}
	if out.Len() != 0 {
		t.Fatalf("invalid FlowKind wrote %x", out.Bytes())
	}

	for _, tc := range []struct {
		kind FlowKind
		mode UDPMode
	}{
		{kind: FlowTCP, mode: UDPSocket},
		{kind: FlowTCP, mode: UDPTarget},
		{kind: FlowUDP, mode: UDPTarget},
	} {
		out.Reset()
		if err := WriteFlowRequestWithMode(&out, tc.kind, tc.mode, Target{}); err == nil {
			t.Fatalf("%v/%v accepted zero Target", tc.kind, tc.mode)
		}
		if out.Len() != 0 {
			t.Fatalf("%v/%v invalid Target wrote %x", tc.kind, tc.mode, out.Bytes())
		}
	}
}

func TestV361ReadFlowRequestTruncationAndAuthOnlyEOF(t *testing.T) {
	if kind, target, ok, err := ReadFlowRequest(bytes.NewReader(nil)); err != nil || ok || kind != 0 || target != (Target{}) {
		t.Fatalf("empty request = %v, %+v, %v, %v", kind, target, ok, err)
	}

	tcp := wireTargetFixtures(t)[0]
	tcpRequest := append([]byte{0x00}, tcp.wire...)
	for n := 1; n < len(tcpRequest); n++ {
		if _, _, ok, err := ReadFlowRequest(bytes.NewReader(tcpRequest[:n])); err == nil || ok {
			t.Fatalf("truncated TCP request %x = ok %v, error %v", tcpRequest[:n], ok, err)
		}
	}

	udpTargetRequest := append([]byte{0x01}, tcp.wire...)
	for n := 1; n < len(udpTargetRequest); n++ {
		if _, _, ok, err := ReadFlowRequestWithMode(bytes.NewReader(udpTargetRequest[:n]), UDPTarget); err == nil || ok {
			t.Fatalf("truncated UDP target request %x = ok %v, error %v", udpTargetRequest[:n], ok, err)
		}
	}
}

type flowRequestErrorWriter struct{ err error }

func (w flowRequestErrorWriter) Write([]byte) (int, error) { return 0, w.err }

func TestV361WriteFlowRequestPropagatesWriterError(t *testing.T) {
	wantErr := errors.New("write failed")
	target := wireTargetFixtures(t)[0].target
	for _, tc := range []struct {
		kind FlowKind
		mode UDPMode
	}{
		{kind: FlowTCP, mode: UDPSocket},
		{kind: FlowUDP, mode: UDPSocket},
		{kind: FlowUDP, mode: UDPTarget},
	} {
		if err := WriteFlowRequestWithMode(flowRequestErrorWriter{wantErr}, tc.kind, tc.mode, target); !errors.Is(err, wantErr) {
			t.Fatalf("%v/%v write error = %v, want %v", tc.kind, tc.mode, err, wantErr)
		}
	}
}
