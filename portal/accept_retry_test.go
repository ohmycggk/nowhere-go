package portal

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

type acceptOnceListener struct {
	err   error
	conns chan net.Conn
}

type acceptSequenceListener struct {
	errs     []error
	conns    chan net.Conn
	accepted chan time.Time
}

func (l *acceptSequenceListener) Accept() (net.Conn, error) {
	if len(l.errs) != 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		return nil, err
	}
	select {
	case conn := <-l.conns:
		l.accepted <- time.Now()
		return conn, nil
	default:
		return nil, context.Canceled
	}
}

func (l *acceptSequenceListener) Close() error   { return nil }
func (l *acceptSequenceListener) Addr() net.Addr { return &net.TCPAddr{} }

func (l *acceptOnceListener) Accept() (net.Conn, error) {
	if l.err != nil {
		err := l.err
		l.err = nil
		return nil, err
	}
	select {
	case conn := <-l.conns:
		return conn, nil
	default:
		return nil, context.Canceled
	}
}

func (l *acceptOnceListener) Close() error   { return nil }
func (l *acceptOnceListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestServeRetriesTransientAcceptError(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	ln := &acceptOnceListener{err: syscall.ECONNABORTED, conns: make(chan net.Conn, 1)}
	ln.conns <- local
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	srv, err := New(Config{
		SharedKey: "0123456789abcdef0123456789abcdef",
		TLS:       &tls.Config{},
		Upstream:  stubPortalUpstream{},
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Serve error = %v, want context cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not retry transient Accept error")
	}
}

func TestRetryAcceptRejectsPermanentError(t *testing.T) {
	if retryAccept(errors.New("permanent listener failure")) {
		t.Fatal("permanent error classified as retryable")
	}
}

func TestServeBacksOffOnAcceptResourceExhaustion(t *testing.T) {
	if !acceptResourceExhausted(syscall.EMFILE) {
		t.Skip("platform does not expose EMFILE")
	}
	local, remote := net.Pipe()
	defer local.Close()
	defer remote.Close()
	ln := &acceptSequenceListener{
		errs:     []error{syscall.EMFILE, syscall.ECONNABORTED, syscall.EMFILE},
		conns:    make(chan net.Conn, 1),
		accepted: make(chan time.Time, 1),
	}
	ln.conns <- local
	srv, err := New(Config{
		SharedKey: "0123456789abcdef0123456789abcdef",
		TLS:       &tls.Config{},
		Upstream:  stubPortalUpstream{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	select {
	case accepted := <-ln.accepted:
		if elapsed := accepted.Sub(start); elapsed < 25*time.Millisecond {
			t.Fatalf("resource backoff elapsed = %s, want at least 10ms + 20ms", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not recover after resource exhaustion")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Serve did not stop after cancellation")
	}
}
