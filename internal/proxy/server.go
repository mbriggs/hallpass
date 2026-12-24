// Package proxy is where gh reaches GitHub. gh sends plain HTTP over the
// broker's Unix socket. The broker checks each request, builds a new one from
// what it parsed, adds the token, and sends that to GitHub over TLS. gh never
// holds the token, so a client that goes around the broker reaches GitHub
// with no credential.
package proxy

import (
	"cmp"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/peer"
)

// maxConns bounds gh's connections. Each gh process opens its own, and one
// command rarely needs more than a few.
const maxConns = 128

// Options configures the gh HTTP proxy server.
type Options struct {
	Config *config.Config
	// Token is the GitHub API token, copied into an owned slice wiped by Close.
	Token []byte
	Log   *slog.Logger
	// Permitted decides which peers may use the broker. Nil refuses all peers.
	Permitted func(peer.Peer) bool
	// Upstream sends requests to GitHub. Nil uses a client that never
	// follows redirects, so the token never goes anywhere GitHub points.
	Upstream *http.Client
	// BodyWait bounds how long a client may take to send a request's
	// body, so one that never sends it can't hold a handler. Zero is 30s.
	BodyWait time.Duration
	// WriteWait bounds how long a client may go without taking more of an
	// answer. Zero is 1 minute.
	WriteWait time.Duration
	// Rates tracks the token's limits. Nil keeps this server's own.
	Rates *Rates
	// Conns bounds gh's connections. Zero is 128.
	Conns int
}

// Server serves the gh socket.
type Server struct {
	cfg       *config.Snapshot
	tokenMu   sync.RWMutex
	token     []byte
	log       *slog.Logger
	permitted func(peer.Peer) bool
	upstream  *http.Client
	storage   *http.Client
	bodyWait  time.Duration
	writeWait time.Duration
	conns     int
	rates     *Rates
}

// NewServer constructs a gh proxy server from opts.
func NewServer(opts Options) (*Server, error) {
	if opts.Config == nil {
		return nil, errors.New("proxy: config is required")
	}
	log := opts.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	permitted := opts.Permitted
	if permitted == nil {
		permitted = func(peer.Peer) bool { return false }
	}
	upstream := opts.Upstream
	if upstream == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone() //nolint:forcetypeassert // nothing here replaces the default
		// GitHub gives up on a request long before this.
		tr.ResponseHeaderTimeout = 2 * time.Minute
		upstream = &http.Client{
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	bodyWait := opts.BodyWait
	if bodyWait <= 0 {
		bodyWait = 30 * time.Second
	}
	writeWait := opts.WriteWait
	if writeWait <= 0 {
		writeWait = time.Minute
	}
	storage := http.DefaultTransport.(*http.Transport).Clone() //nolint:forcetypeassert // as above
	storage.ResponseHeaderTimeout = 2 * time.Minute
	return &Server{
		rates:     cmp.Or(opts.Rates, &Rates{}),
		conns:     cmp.Or(opts.Conns, maxConns),
		writeWait: writeWait,
		cfg:       opts.Config.Snapshot(),
		token:     slices.Clone(opts.Token),
		log:       log,
		permitted: permitted,
		upstream:  upstream,
		storage: &http.Client{
			// No limit on the whole download, which can be a large artifact
			// on a slow link. patient cuts off a client that stops taking it.
			Transport:     storage,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		bodyWait: bodyWait,
	}, nil
}

// Close wipes the server's in-memory token bytes.
func (s *Server) Close() {
	s.tokenMu.Lock()
	clear(s.token)
	s.token = nil
	s.tokenMu.Unlock()
}

func (s *Server) hasToken() bool {
	s.tokenMu.RLock()
	defer s.tokenMu.RUnlock()
	return len(s.token) > 0
}

func (s *Server) authHeader() (string, bool) {
	s.tokenMu.RLock()
	defer s.tokenMu.RUnlock()
	if len(s.token) == 0 {
		return "", false
	}
	return "token " + string(s.token), true
}

type ctxKey struct{}

func peerFrom(ctx context.Context) peer.Peer {
	p, _ := ctx.Value(ctxKey{}).(peer.Peer)
	return p
}

func (s *Server) httpServer(h http.Handler) *http.Server {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, ctxKey{}, peer.Of(c))
		},
	}
	// HTTP/1.1 only: no h2c, no upgrades.
	var protos http.Protocols
	protos.SetHTTP1(true)
	srv.Protocols = &protos
	return srv
}

// copyHeaders copies only the named headers.
func copyHeaders(dst, src http.Header, names ...string) {
	for _, n := range names {
		for _, v := range src.Values(n) {
			dst.Add(n, v)
		}
	}
}

// upstreamProblem turns GitHub's credential failures into messages that say
// what to do. It returns "" for anything else.
func upstreamProblem(resp *http.Response) string {
	if sso := resp.Header.Get("X-GitHub-SSO"); strings.HasPrefix(sso, "required") {
		_, u, _ := strings.Cut(sso, "url=")
		return "this org requires SAML SSO authorization for hallpass's token. Open " + u + " as yourself (the link works for an hour)"
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return "GitHub rejected hallpass's token. It expired or was revoked. Run sudo /opt/hallpass/bin/hallpass login, or install-pat"
	}
	return ""
}

// flushCopy streams src to dst, flushing rw after each chunk, so gh sees
// long responses like run logs as GitHub sends them.
func flushCopy(dst io.Writer, rw http.ResponseWriter, src io.Reader) {
	rc := http.NewResponseController(rw)
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			return
		}
	}
}
