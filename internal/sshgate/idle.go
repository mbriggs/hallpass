package sshgate

import (
	"net"
	"sync"
	"time"
)

// idleConn pushes its deadline forward by timeout on every read and write,
// so a long clone keeps going while a connection where nothing moves is
// cut. SetDeadline moves the deadline of a read or write already waiting,
// so traffic either way keeps both alive. A zero timeout leaves the
// connection's existing deadline untouched (used during an SSH handshake).
type idleConn struct {
	net.Conn
	mu      sync.Mutex
	timeout time.Duration
}

func newIdleConn(c net.Conn, timeout time.Duration) *idleConn {
	return &idleConn{Conn: c, timeout: timeout}
}

func (c *idleConn) setTimeout(d time.Duration) {
	c.mu.Lock()
	c.timeout = d
	c.mu.Unlock()
}

// setIdle updates the idle timeout and immediately applies (or clears when
// d <= 0) the underlying connection deadline, serialized with Read/Write
// deadline refreshes.
func (c *idleConn) setIdle(d time.Duration) {
	c.mu.Lock()
	c.timeout = d
	var dl time.Time
	if d > 0 {
		dl = time.Now().Add(d)
	}
	_ = c.Conn.SetDeadline(dl)
	c.mu.Unlock()
}

func (c *idleConn) touch() {
	c.mu.Lock()
	if c.timeout > 0 {
		_ = c.Conn.SetDeadline(time.Now().Add(c.timeout))
	}
	c.mu.Unlock()
}

func (c *idleConn) Read(p []byte) (int, error) {
	c.touch()
	return c.Conn.Read(p)
}

func (c *idleConn) Write(p []byte) (int, error) {
	c.touch()
	return c.Conn.Write(p)
}
