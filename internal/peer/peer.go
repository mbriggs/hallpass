package peer

import (
	"net"
	"slices"
)

// Peer is who is on the other end of a Unix socket, as the kernel reports it.
type Peer struct {
	Known bool
	UID   uint32
	PID   int32
	// Procs is the client's process chain, nearest first, for the audit log.
	Procs string
}

// Permitted reports whether the kernel identified the peer and its UID is listed.
func (p Peer) Permitted(uids []uint32) bool {
	return p.Known && slices.Contains(uids, p.UID)
}

// accepted is the connection the listener accepted, from under whatever wraps
// it.
func accepted(conn net.Conn) net.Conn {
	for {
		w, ok := conn.(interface{ NetConn() net.Conn })
		if !ok {
			return conn
		}
		conn = w.NetConn()
	}
}
