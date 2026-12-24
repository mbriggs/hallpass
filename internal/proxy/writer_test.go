package proxy

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/peer"
)

// A client that asks for something long and never reads it loses its
// connection, and the broker drops GitHub's answer. One that reads slowly,
// for longer than the wait in all, gets everything.
func TestClientThatStopsReading(t *testing.T) {
	t.Parallel()
	const size = 4 << 20
	gone := make(chan struct{}, 2)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { gone <- struct{}{} }()
		buf := make([]byte, 64<<10)
		for range size / len(buf) {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}))
	t.Cleanup(up.Close)
	sock := filepath.Join(t.TempDir(), "gh.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	const wait = 300 * time.Millisecond
	srv := mustServer(t, Options{
		Config:    &config.Config{APIURL: up.URL, Token: &config.Token{Login: "mbriggs"}, Repos: []config.Repo{{Match: "acme/widgets"}}},
		Token:     []byte(testToken),
		Log:       slog.New(slog.DiscardHandler),
		Permitted: func(p peer.Peer) bool { return p.Known && p.UID == uint32(os.Getuid()) },
		WriteWait: wait,
	})
	go srv.ServeGH(ln)
	ask := func() net.Conn {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		io.WriteString(c, "GET /repos/acme/widgets/contents/big HTTP/1.1\r\nHost: api.github.com\r\nConnection: close\r\n\r\n")
		return c
	}

	stalled := ask()
	select {
	case <-gone:
	case <-time.After(10 * time.Second):
		t.Fatal("a client that never reads still held its request")
	}
	stalled.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _ := io.Copy(io.Discard, stalled); n >= size {
		t.Errorf("the stalled client got all %d bytes", n)
	}

	slow := ask()
	slow.SetReadDeadline(time.Now().Add(20 * time.Second))
	var got int64
	for start := time.Now(); ; {
		n, err := io.CopyN(io.Discard, slow, 256<<10)
		got += n
		if err != nil {
			if d := time.Since(start); d < wait {
				t.Errorf("the slow client took only %v, less than the wait", d)
			}
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got < size {
		t.Errorf("the slow client got %d bytes of %d", got, size)
	}
}
