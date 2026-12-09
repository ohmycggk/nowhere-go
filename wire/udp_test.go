package wire

import "testing"

func TestV361UDPModeParseStringAndValid(t *testing.T) {
	tests := []struct {
		value string
		mode  UDPMode
	}{
		{value: "socket", mode: UDPSocket},
		{value: "target", mode: UDPTarget},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			mode, err := ParseUDPMode(tt.value)
			if err != nil {
				t.Fatal(err)
			}
			if mode != tt.mode {
				t.Fatalf("ParseUDPMode(%q) = %v, want %v", tt.value, mode, tt.mode)
			}
			if got := mode.String(); got != tt.value {
				t.Fatalf("String() = %q, want %q", got, tt.value)
			}
			if !mode.Valid() {
				t.Fatalf("%v should be valid", mode)
			}
		})
	}
	if UDPSocket != 0 || UDPTarget != 1 {
		t.Fatalf("UDP mode values = %d/%d, want 0/1", UDPSocket, UDPTarget)
	}
	for _, value := range []string{"", "Socket", "TARGET", " socket", "target ", "0", "1", "udp"} {
		t.Run("invalid_"+value, func(t *testing.T) {
			if _, err := ParseUDPMode(value); err == nil || err.Error() != "udp must be socket or target" {
				t.Fatalf("ParseUDPMode(%q) error = %v", value, err)
			}
		})
	}
	for _, mode := range []UDPMode{2, 3, 255} {
		if mode.Valid() {
			t.Fatalf("UDPMode(%d) reported valid", mode)
		}
		if got := mode.String(); got == "socket" || got == "target" {
			t.Fatalf("invalid mode %d string = %q", mode, got)
		}
	}
}
