package admit

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// flaky fails its first accepts, as when the process has no file descriptors
// left.
type flaky struct {
	net.Listener
	left atomic.Int32
}

func (f *flaky) Accept() (net.Conn, error) {
	if f.left.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
	}
	return f.Listener.Accept()
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func dial(t *testing.T, ln net.Listener) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}

func echo(c net.Conn) {
	defer c.Close()
	_, _ = io.Copy(c, c)
}

func answers(c net.Conn) bool {
	_, _ = c.Write([]byte("x"))
	b := make([]byte, 1)
	_, err := io.ReadFull(c, b)
	return err == nil && b[0] == 'x'
}

func TestAcceptFailureDoesntStopServing(t *testing.T) {
	t.Parallel()
	f := &flaky{Listener: listen(t)}
	f.left.Store(4)
	ln := Limit(f, "test", 4, slog.New(slog.DiscardHandler), nil)
	done := make(chan error, 1)
	go func() { done <- Serve(ln, echo) }()
	if !answers(dial(t, f.Listener)) {
		t.Error("no answer after accept failed")
	}
	ln.Close()
	if err := <-done; err != nil {
		t.Errorf("Serve after Close: %v", err)
	}
}

func TestCloseEndsTheWait(t *testing.T) {
	t.Parallel()
	f := &flaky{Listener: listen(t)}
	f.left.Store(1 << 30)
	ln := Limit(f, "test", 1, slog.New(slog.DiscardHandler), nil)
	done := make(chan error, 1)
	go func() { _, err := ln.Accept(); done <- err }()
	time.Sleep(20 * time.Millisecond)
	ln.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("got %v, want net.ErrClosed", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("Accept kept waiting after Close")
	}
}

func TestLimitRefusesThenRecovers(t *testing.T) {
	t.Parallel()
	raw := listen(t)
	ln := Limit(raw, "test", 1, slog.New(slog.DiscardHandler), func(c net.Conn) { _, _ = c.Write([]byte("full")) })
	go Serve(ln, echo)
	first := dial(t, raw)
	if !answers(first) {
		t.Fatal("first connection got no answer")
	}
	if b, _ := io.ReadAll(dial(t, raw)); string(b) != "full" {
		t.Errorf("connection past the limit got %q", b)
	}
	first.Close()
	for range 100 {
		if answers(dial(t, raw)) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("the place never came back after the first connection closed")
}

// A client past the limit that won't take its refusal doesn't hold up the
// next accept.
func TestSlowRefusalsDontBlockAccept(t *testing.T) {
	t.Parallel()
	raw := listen(t)
	hold := make(chan struct{})
	ln := Limit(raw, "test", 1, slog.New(slog.DiscardHandler), func(net.Conn) { <-hold })
	go Serve(ln, echo)
	defer close(hold)
	first := dial(t, raw)
	if !answers(first) {
		t.Fatal("first connection got no answer")
	}
	for range maxRefusals + 3 {
		dial(t, raw)
	}
	// Past maxRefusals, connections close at once.
	if b, err := io.ReadAll(dial(t, raw)); err != nil || len(b) != 0 {
		t.Errorf("got %q, %v; want a closed connection", b, err)
	}
	first.Close()
	for range 100 {
		if answers(dial(t, raw)) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("refusals held up accept")
}
