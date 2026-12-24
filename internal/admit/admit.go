// Package admit accepts connections for the broker's sockets. It keeps one
// client's connections from using up the broker, and one failed accept from
// stopping it.
package admit

import (
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"
)

const (
	firstWait = 5 * time.Millisecond
	maxWait   = time.Second
	// refuseWait bounds writing a refusal. A client can make its buffer too
	// small to take even a short one.
	refuseWait = 100 * time.Millisecond
	// maxRefusals bounds the refusals being written. Past it, a connection
	// closes without one.
	maxRefusals = 8
)

// Listener accepts at most a set number of connections at once. Closing a
// connection frees its place.
type Listener struct {
	net.Listener
	name   string
	log    *slog.Logger
	refuse func(net.Conn)
	slots  chan struct{}
	// refusals holds a place for each refusal being written.
	refusals chan struct{}

	stopOnce sync.Once
	stopped  chan struct{}
}

// Limit wraps ln to hold at most conns connections. A connection past that is
// closed, after refuse, if set, tells the client why.
func Limit(ln net.Listener, name string, conns int, log *slog.Logger, refuse func(net.Conn)) *Listener {
	return &Listener{
		Listener: ln, name: name, log: log, refuse: refuse,
		slots: make(chan struct{}, conns), refusals: make(chan struct{}, maxRefusals), stopped: make(chan struct{}),
	}
}

// Close stops accepting, including an Accept that's waiting to try again.
func (l *Listener) Close() error {
	l.stopOnce.Do(func() { close(l.stopped) })
	return l.Listener.Close()
}

// Accept waits for a connection there's room for. A failure other than the
// listener closing, like running out of file descriptors, passes once other
// connections close, so it waits and tries again.
func (l *Listener) Accept() (net.Conn, error) {
	wait := firstWait
	full := false
	for {
		c, err := l.Listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil, err
		}
		if err != nil {
			if wait == firstWait {
				l.log.Error("accept failed; trying again", "socket", l.name, "err", err)
			}
			select {
			case <-l.stopped:
				return nil, net.ErrClosed
			case <-time.After(wait):
			}
			wait = min(wait*2, maxWait)
			continue
		}
		wait = firstWait
		select {
		case l.slots <- struct{}{}:
			return &conn{Conn: c, release: sync.OnceFunc(func() { <-l.slots })}, nil
		default:
		}
		// One line for each run of refusals, so a client that keeps
		// connecting can't fill the log.
		if !full {
			full = true
			l.log.Warn("refused", "socket", l.name, "reason", "too many connections")
		}
		l.turnAway(c)
	}
}

// turnAway closes c, telling the client why if it can without making Accept
// wait for the client to listen.
func (l *Listener) turnAway(c net.Conn) {
	if l.refuse != nil {
		select {
		case l.refusals <- struct{}{}:
			go func() {
				defer func() { <-l.refusals }()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(refuseWait))
				l.refuse(c)
			}()
			return
		default:
		}
	}
	c.Close()
}

// conn gives its place back when it closes.
type conn struct {
	net.Conn
	release func()
}

func (c *conn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

// NetConn is the connection the listener accepted, for asking the kernel who
// is on the other end.
func (c *conn) NetConn() net.Conn { return c.Conn }

// Serve runs handle on each connection ln accepts, until ln closes. handle
// must close the connection.
func Serve(ln net.Listener, handle func(net.Conn)) error {
	for {
		c, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			return err
		}
		go handle(c)
	}
}
