package flowio

import "io"

// PacketWriter writes one complete packet. A false result with a nil error
// means the packet was consumed without being sent (for example, an invalid or
// oversized datagram); callers must not treat that as successful forwarding.
// A non-nil error is fatal to the flow.
type PacketWriter interface {
	WritePacket([]byte) (bool, error)
}

// WritePacket writes one complete packet, using a structural PacketWriter when
// the destination provides one. The fallback preserves io.Writer semantics and
// reports a short nil-error write as io.ErrShortWrite.
func WritePacket(w io.Writer, p []byte) (bool, error) {
	if pw, ok := w.(PacketWriter); ok {
		return pw.WritePacket(p)
	}
	n, err := w.Write(p)
	if err != nil {
		return false, err
	}
	if n != len(p) {
		return false, io.ErrShortWrite
	}
	return true, nil
}
