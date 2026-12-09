package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/ohmycggk/nowhere-go/qio"
	"github.com/ohmycggk/nowhere-go/runtime"
	"github.com/ohmycggk/nowhere-go/wire"
	"github.com/quic-go/quic-go"
)

func nw3QuicConfig(idle time.Duration, profile runtime.Profile, opened *atomic.Bool, morph bool) *quic.Config {
	if idle <= 0 {
		idle = runtime.DefaultUDPIdleTimeout
	}
	connWindow := profile.Connection
	if opened != nil {
		connWindow = runtime.PreAuthConnWindow
	}
	cfg := &quic.Config{
		EnableDatagrams:                true,
		MaxIdleTimeout:                 idle,
		KeepAlivePeriod:                idle / 2,
		Allow0RTT:                      false,
		InitialStreamReceiveWindow:     profile.Stream,
		MaxStreamReceiveWindow:         profile.Stream,
		InitialConnectionReceiveWindow: connWindow,
		MaxConnectionReceiveWindow:     profile.Connection,
	}
	if opened != nil {
		cfg.AllowConnectionWindowIncrease = func(*quic.Conn, uint64) bool {
			return opened.Load()
		}
	}
	if morph {
		// Morph prefixes a 12-byte nonce to every UDP datagram below QUIC.
		// Keep QUIC's packets at the protocol minimum and skip path-MTU
		// discovery so the masked datagram stays inside the 1280-byte IPv6
		// minimum instead of probing the path MTU and overshooting by 12.
		cfg.DisablePathMTUDiscovery = true
		cfg.InitialPacketSize = 1200
	}
	return cfg
}

func nw3ServerTLS(base *tls.Config) *tls.Config {
	cfg := base.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.NextProtos = []string{wire.ALPN}
	cfg.SessionTicketsDisabled = true
	return cfg
}

type nw3Listener struct {
	ln     *quic.Listener
	opened *atomic.Bool
}

func listenNW3QUIC(pc net.PacketConn, tlsCfg *tls.Config, idle time.Duration, profile runtime.Profile, morph bool) (*nw3Listener, error) {
	opened := &atomic.Bool{}
	ln, err := quic.Listen(pc, nw3ServerTLS(tlsCfg), nw3QuicConfig(idle, profile, opened, morph))
	if err != nil {
		return nil, err
	}
	return &nw3Listener{ln: ln, opened: opened}, nil
}

func (l *nw3Listener) Accept(ctx context.Context) (qio.Conn, error) {
	c, err := l.ln.Accept(ctx)
	if err != nil {
		return nil, err
	}
	return newNW3Conn(c, l.opened), nil
}

func (l *nw3Listener) Close() error { return l.ln.Close() }

func dialNW3QUIC(ctx context.Context, pc net.PacketConn, addr string, tlsCfg *tls.Config, idle time.Duration, profile runtime.Profile, morph bool) (qio.Conn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	cfg := tlsCfg.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.NextProtos = []string{wire.ALPN}
	cfg.ClientSessionCache = nil
	c, err := quic.Dial(ctx, pc, udpAddr, cfg, nw3QuicConfig(idle, profile, nil, morph))
	if err != nil {
		return nil, err
	}
	return newNW3Conn(c, nil), nil
}

type nw3Conn struct {
	c         *quic.Conn
	opened    *atomic.Bool
	maxData   atomic.Int64
	datagrams bool
}

func newNW3Conn(c *quic.Conn, opened *atomic.Bool) *nw3Conn {
	return &nw3Conn{
		c:         c,
		opened:    opened,
		datagrams: c.ConnectionState().SupportsDatagrams.Remote,
	}
}

// ReleasePreAuth lets the Portal connection window grow after AuthFrame.
func (c *nw3Conn) ReleasePreAuth() {
	if c.opened != nil {
		c.opened.Store(true)
	}
}

func (c *nw3Conn) TLSVersion() uint16 { return c.c.ConnectionState().TLS.Version }
func (c *nw3Conn) ALPN() string       { return c.c.ConnectionState().TLS.NegotiatedProtocol }
func (c *nw3Conn) Exporter() ([]byte, error) {
	st := c.c.ConnectionState().TLS
	return (&st).ExportKeyingMaterial(wire.ExporterLabel, []byte{}, wire.ExporterLen)
}

func (c *nw3Conn) AcceptStream(ctx context.Context) (qio.Stream, error) {
	st, err := c.c.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &nw3Stream{Stream: st}, nil
}

func (c *nw3Conn) OpenStream(ctx context.Context) (qio.Stream, error) {
	st, err := c.c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return &nw3Stream{Stream: st}, nil
}

func (c *nw3Conn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return c.c.ReceiveDatagram(ctx)
}

func (c *nw3Conn) SendDatagram(b []byte) error {
	return classifyDatagramError(c.c.SendDatagram(b), &c.maxData)
}

func classifyDatagramError(err error, maxData *atomic.Int64) error {
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(err, &tooLarge) {
		if maxData != nil && tooLarge.MaxDatagramPayloadSize > 0 {
			maxData.Store(tooLarge.MaxDatagramPayloadSize)
		}
		return wire.ErrDatagramTooLarge
	}
	return err
}

func (c *nw3Conn) MaxDatagramSize() int {
	if !c.datagrams {
		return 0
	}
	if n := c.maxData.Load(); n > 0 {
		return int(n)
	}
	return 1200
}

func (c *nw3Conn) CloseWithError(code uint64, message string) error {
	return c.c.CloseWithError(quic.ApplicationErrorCode(code), message)
}
func (c *nw3Conn) Context() context.Context { return c.c.Context() }
func (c *nw3Conn) RemoteAddr() net.Addr     { return c.c.RemoteAddr() }

type nw3Stream struct{ *quic.Stream }

func (s *nw3Stream) ID() uint64        { return uint64(s.Stream.StreamID()) }
func (s *nw3Stream) CloseWrite() error { return s.Stream.Close() }
func (s *nw3Stream) Close() error      { s.CancelRead(0); return s.Stream.Close() }
func (s *nw3Stream) SetDeadline(t time.Time) error {
	return s.Stream.SetDeadline(t)
}
func (s *nw3Stream) SetReadDeadline(t time.Time) error  { return s.Stream.SetReadDeadline(t) }
func (s *nw3Stream) SetWriteDeadline(t time.Time) error { return s.Stream.SetWriteDeadline(t) }
