// Package broker holds the broker's credentials and answers its control
// socket.
//
// A client sends one JSON request line and reads one JSON response. The kernel
// reports each client's uid, and only uids in the config get an answer. git
// and gh reach GitHub through the broker's other sockets, which never hand out
// long-lived credentials. For configured AWS profiles, the broker keeps the
// IAM user access key sealed inside the broker and mints short-lived STS role
// sessions on demand.
package broker

import (
	"bufio"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mbriggs/hallpass/internal/admit"
	"github.com/mbriggs/hallpass/internal/awssts"
	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/github"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/keys"
	"github.com/mbriggs/hallpass/internal/peer"
	"github.com/mbriggs/hallpass/internal/sign"
	"github.com/mbriggs/hallpass/internal/wire"
)

// Creds are the credentials the broker loaded. Any of them may be missing.
type Creds struct {
	Token   []byte
	SSH     crypto.Signer
	Signing crypto.Signer
	AWS     map[string]awssts.SourceCreds
	// Problems explains, per credential, why one the config names didn't
	// load.
	Problems map[string]string
}

// Close wipes the in-memory token and AWS secret key bytes.
func (c *Creds) Close() {
	clear(c.Token)
	c.Token = nil
	for name, src := range c.AWS {
		src.Close()
		delete(c.AWS, name)
	}
	c.AWS = nil
}

// LoadCreds loads whatever credentials cfg names.
func LoadCreds(cfg *config.Config) Creds {
	c := Creds{
		AWS:      map[string]awssts.SourceCreds{},
		Problems: map[string]string{},
	}
	if cfg.Token != nil {
		if ref, err := gitref.ParseKeyRef(cfg.Token.Secret); err != nil {
			c.Problems["token"] = err.Error()
		} else if secret, err := keys.Unseal(ref.Backend, ref.Path); err != nil {
			c.Problems["token"] = "can't unseal the token: " + err.Error()
		} else {
			c.Token = secret
		}
	}
	load := func(name string, k *config.Key) crypto.Signer {
		if k == nil {
			return nil
		}
		ref, err := gitref.ParseKeyRef(k.Key)
		if err != nil {
			c.Problems[name] = err.Error()
			return nil
		}
		s, err := keys.LoadSigner(ref.Backend, ref.Path)
		if err != nil {
			c.Problems[name] = "can't load the key: " + err.Error()
			return nil
		}
		return s
	}
	c.SSH = load("ssh", cfg.SSH)
	c.Signing = load("signing", cfg.Signing)
	for _, p := range cfg.AWS {
		ref, err := gitref.ParseKeyRef(p.Secret)
		if err != nil {
			c.Problems["aws:"+p.Name] = err.Error()
			continue
		}
		raw, err := keys.Unseal(ref.Backend, ref.Path)
		if err != nil {
			c.Problems["aws:"+p.Name] = "can't unseal the AWS key: " + err.Error()
			continue
		}
		src, err := awssts.ParseSourceCreds(raw)
		clear(raw)
		if err != nil {
			c.Problems["aws:"+p.Name] = "can't parse the AWS key: " + err.Error()
			continue
		}
		c.AWS[p.Name] = src
	}
	return c
}

// Options configures a control-socket server.
type Options struct {
	Config   *config.Config
	Creds    Creds
	Log      *slog.Logger
	Refusals func() map[string]uint64
	HTTP     *http.Client
	// SSHCheck confirms GitHub accepts the SSH key, and says which address
	// it reached GitHub at.
	SSHCheck func() (login, addr string, err error)
	Version  string
	Binary   string
}

// Server answers the control socket.
type Server struct {
	refusals func() map[string]uint64
	cfg      *config.Snapshot
	credsMu  sync.RWMutex
	creds    Creds
	awsCache *awsSessionCache
	now      func() time.Time
	log      *slog.Logger
	http     *http.Client
	sshCheck func() (login, addr string, err error)
	version  string
	binary   string

	checks checker
}

// maxConns bounds the control socket's connections. git opens one for each
// commit it signs.
const maxConns = 64

// NewServer constructs a control-socket server from opts.
func NewServer(opts Options) (*Server, error) {
	if opts.Config == nil {
		return nil, errors.New("broker: config is required")
	}
	log := opts.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	hc := opts.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	creds := opts.Creds
	creds.Token = slices.Clone(opts.Creds.Token)
	creds.AWS = cloneAWSCreds(opts.Creds.AWS)
	return &Server{
		refusals: opts.Refusals,
		cfg:      opts.Config.Snapshot(),
		creds:    creds,
		awsCache: newAWSSessionCache(),
		now:      time.Now,
		log:      log,
		http:     hc,
		sshCheck: opts.SSHCheck,
		version:  opts.Version,
		binary:   opts.Binary,
		checks:   checker{waits: make(chan struct{}, maxCheckWaits)},
	}, nil
}

// Close wipes the server's owned copies of API token bytes, AWS source keys,
// and cached STS sessions.
func (s *Server) Close() {
	s.awsCache.Close()
	s.credsMu.Lock()
	s.creds.Close()
	s.credsMu.Unlock()
}

func (s *Server) token() string {
	s.credsMu.RLock()
	defer s.credsMu.RUnlock()
	return string(s.creds.Token)
}

func (s *Server) Serve(ln net.Listener) error {
	ln = admit.Limit(ln, "hallpass", maxConns, s.log, func(c net.Conn) {
		answer(c, wire.Response{Error: "the broker is handling too many requests; try again"})
	})
	return admit.Serve(ln, s.handle)
}

func answer(conn net.Conn, resp wire.Response) {
	b, _ := json.Marshal(resp)
	_, _ = conn.Write(append(b, '\n'))
}

// Permitted reports whether the peer may use the broker at all.
func (s *Server) Permitted(p peer.Peer) bool {
	return p.Permitted(s.cfg.UIDs())
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	p := peer.Of(conn)
	log := s.log.With("uid", p.UID, "pid", p.PID, "procs", p.Procs)

	resp := s.respond(conn, p, log)
	// A status check can outlast the deadline the request had.
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	answer(conn, resp)
}

func (s *Server) respond(conn net.Conn, p peer.Peer, log *slog.Logger) wire.Response {
	if !s.Permitted(p) {
		log.Warn("refused", "reason", "uid not permitted")
		return wire.Response{Error: fmt.Sprintf("uid %d may not use hallpass", p.UID)}
	}
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 64<<10), wire.MaxControlRequest)
	refuse := func(reason string) wire.Response {
		log.Warn("refused", "reason", reason)
		return wire.Response{Error: reason}
	}
	if !sc.Scan() {
		return refuse("empty request")
	}
	var req wire.Request
	if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
		return refuse("malformed request")
	}
	if req.Version != wire.ProtocolVersion {
		return refuse(fmt.Sprintf("unsupported protocol version %d (broker expects %d)", req.Version, wire.ProtocolVersion))
	}
	switch req.Op {
	case "refusals":
		if s.refusals == nil {
			return refuse("refusal counters unavailable")
		}
		log.Info("allowed", "op", "refusals")
		return wire.Response{Refusals: s.refusals()}
	case "status":
		log.Info("allowed", "op", "status", "check", req.Check)
		if req.Check {
			st, err := s.checks.get(s.now, checkWait, func(ctx context.Context) *wire.Status { return s.status(ctx, true) })
			if err != nil {
				return refuse(err.Error())
			}
			return wire.Response{Status: st}
		}
		return wire.Response{Status: s.status(context.Background(), false)}
	case "sign":
		return s.sign(req.Data, log)
	case "aws-cred":
		return s.awsCred(req.Profile, log)
	}
	return refuse(fmt.Sprintf("unknown op %q", req.Op))
}

func (s *Server) sign(data []byte, log *slog.Logger) wire.Response {
	if s.creds.Signing == nil {
		return wire.Response{Error: "this machine has no signing key. Create one: sudo /opt/hallpass/bin/hallpass signing-key create"}
	}
	what, err := sign.Describe(data)
	if err != nil {
		log.Warn("refused", "op", "sign", "reason", err.Error())
		return wire.Response{Error: err.Error()}
	}
	sig, err := sign.Sign(s.creds.Signing, data)
	if err != nil {
		log.Error("signing failed", "err", err)
		return wire.Response{Error: "signing failed: " + err.Error()}
	}
	log.Info("signed", "object", what)
	return wire.Response{Signature: string(sig)}
}

// status reports the broker's credentials and policy. With check, it also
// asks GitHub and AWS whether they take the credentials, all at once, until
// ctx ends.
func (s *Server) status(ctx context.Context, check bool) *wire.Status {
	cfg := s.cfg
	st := &wire.Status{Checked: check, Version: s.version, Binary: s.binary}
	var asks sync.WaitGroup
	defer asks.Wait()
	if t := cfg.Token(); t != nil {
		st.Token = &wire.CredStatus{Problem: s.creds.Problems["token"], Login: t.Login, Source: t.Source, Created: t.Created, Expires: t.Expires}
		if tok := s.token(); check && tok != "" {
			asks.Go(func() {
				info, err := github.CheckToken(ctx, s.http, cfg.API(), tok)
				switch {
				case err != nil:
					st.Token.CheckError = err.Error()
				case !slices.Equal(info.Scopes, []string{"repo"}):
					st.Token.CheckError = fmt.Sprintf("the token's scopes are %v; hallpass needs exactly [repo]", info.Scopes)
				}
			})
		}
	}
	if k := cfg.SSH(); k != nil {
		st.SSH = &wire.CredStatus{Problem: s.creds.Problems["ssh"], Public: k.Public}
		if check && s.sshCheck != nil {
			asks.Go(func() {
				login, addr, err := s.checkSSH(ctx)
				if err != nil {
					st.SSH.CheckError = err.Error()
					return
				}
				st.SSH.Login, st.SSH.Addr = login, addr
			})
		}
	}
	if k := cfg.Signing(); k != nil {
		st.Signing = &wire.CredStatus{Problem: s.creds.Problems["signing"], Public: k.Public}
	}
	st.AWS = s.awsStatus(ctx, check, &asks)
	st.Policy = opChanges(cfg.Allow(), cfg.Deny())
	for _, r := range cfg.Repos() {
		e := r.Match
		if r.Access == "read" {
			e += " (read)"
		}
		if ops := opChanges(r.Allow, r.Deny); ops != "" {
			e += " (" + ops + ")"
		}
		st.Repos = append(st.Repos, e)
	}
	return st
}

// checkSSH asks GitHub about the SSH key, and stops waiting when ctx ends. The
// probe goes on after that until its own dial and idle limits end it.
func (s *Server) checkSSH(ctx context.Context) (login, addr string, err error) {
	type answer struct {
		login, addr string
		err         error
	}
	got := make(chan answer, 1)
	go func() {
		login, addr, err := s.sshCheck()
		got <- answer{login, addr, err}
	}()
	select {
	case a := <-got:
		return a.login, a.addr, a.err
	case <-ctx.Done():
		return "", "", errors.New("GitHub took too long to answer over SSH")
	}
}

// opChanges summarizes a layer's allow and deny lists, like
// "+pr.merge -labels +read:deployments".
func opChanges(allow, deny []config.Grant) string {
	var parts []string
	for _, o := range allow {
		parts = append(parts, "+"+string(o))
	}
	for _, o := range deny {
		parts = append(parts, "-"+string(o))
	}
	return strings.Join(parts, " ")
}
