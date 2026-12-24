package proxy

import (
	"net/http"
	"time"
)

// patient is a ResponseWriter that gives the client wait to take each part of
// an answer, so one that stops reading can't hold its connection. A slow
// client that keeps reading gets a long answer whole.
type patient struct {
	http.ResponseWriter
	rc   *http.ResponseController
	wait time.Duration
}

func newPatient(w http.ResponseWriter, wait time.Duration) *patient {
	return &patient{ResponseWriter: w, rc: http.NewResponseController(w), wait: wait}
}

// extend restarts the clock. The server writes what's still buffered after
// the handler returns, so the handler ends with it too.
func (p *patient) extend() { _ = p.rc.SetWriteDeadline(time.Now().Add(p.wait)) }

func (p *patient) Write(b []byte) (int, error) {
	n := 0
	for {
		c := min(len(b)-n, 64<<10)
		p.extend()
		m, err := p.ResponseWriter.Write(b[n : n+c])
		if n += m; err != nil || n >= len(b) {
			return n, err
		}
	}
}

// Unwrap lets http.ResponseController reach the server's own writer.
func (p *patient) Unwrap() http.ResponseWriter { return p.ResponseWriter }
