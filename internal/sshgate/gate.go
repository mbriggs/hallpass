package sshgate

import (
	"bufio"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mbriggs/hallpass/internal/admit"
	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/peer"
	"github.com/mbriggs/hallpass/internal/wire"
)

// Options configures the SSH gate server.
type Options struct {
	Config *config.Config
	Signer crypto.Signer
	Ledger *Ledger
	OwnPR  func(context.Context, gitref.Repo, string, string) bool
	// Spool holds each pushed pack while the gate checks it. Without one,
	// the gate refuses pushes that carry a pack.
	Spool     *Spool
	Log       *slog.Logger
	Permitted func(peer.Peer) bool
	// Addrs and HostKeys default to GitHubAddrs and GitHubHostKeys. Tests
	// point them at local servers.
	Addrs    []string
	HostKeys []string
	// CurrentName asks GitHub what a repo is called now. The gate follows
	// an old name left by a rename or transfer only when the allowlist
	// covers the new name too. Nil, as on a machine with no token, skips
	// the check.
	CurrentName func(context.Context, gitref.Repo) (gitref.Repo, error)
	// GitURL is where the gate fetches repos outside the allowlist, without
	// a credential. It defaults to DefaultGitURL; tests point it at a local
	// server.
	GitURL string
	Limits Limits
	// PackChecks holds a place for each pack being checked. Gates in one
	// broker share one, since a check can take 2 GB of memory. Nil makes one
	// from Limits.Checks.
	PackChecks chan struct{}
	// Fetches holds a place for each fetch without a credential, which gates
	// share because GitHub limits those by the machine's address. Nil makes
	// one from Limits.Anonymous.
	Fetches chan struct{}
}

// Limits bounds the gate's connections, checks, and upstream dial budgets.
// Zero fields take defaults.
type Limits struct {
	Conns      int
	HeaderWait time.Duration
	Idle       time.Duration
	Checks     int
	CheckWait  time.Duration
	Anonymous  int
	// QuickDial is the dial+SSH handshake budget for addresses that have a
	// fallback after them; FullDial is the budget for the last address and
	// Check's post-handshake timeout.
	QuickDial time.Duration
	FullDial  time.Duration
}

func (l Limits) withDefaults() Limits {
	if l.Conns <= 0 {
		l.Conns = 64
	}
	if l.HeaderWait <= 0 {
		l.HeaderWait = 10 * time.Second
	}
	if l.Idle <= 0 {
		l.Idle = 10 * time.Minute
	}
	if l.Checks <= 0 {
		l.Checks = 1
	}
	if l.CheckWait <= 0 {
		l.CheckWait = 2 * time.Minute
	}
	if l.Anonymous <= 0 {
		l.Anonymous = 16
	}
	if l.QuickDial <= 0 {
		l.QuickDial = 5 * time.Second
	}
	if l.FullDial <= 0 {
		l.FullDial = 20 * time.Second
	}
	return l
}

// Server serves the SSH socket.
type Server struct {
	cfg         *config.Snapshot
	sshSigner   ssh.Signer
	ledger      *Ledger
	ownPR       func(context.Context, gitref.Repo, string, string) bool
	spool       *Spool
	log         *slog.Logger
	permitted   func(peer.Peer) bool
	addrs       []string
	pinnedKeys  []ssh.PublicKey
	hostKeyAlgs []string
	currentName func(context.Context, gitref.Repo) (gitref.Repo, error)
	gitBase     *url.URL

	limits    Limits
	checks    chan struct{}
	anonymous chan struct{}

	mu sync.Mutex
	// last is the address the last connection reached, tried first next
	// time, so a network that blocks port 22 waits on it only once.
	last string
}

// NewServer validates opts, pre-parses pinned host keys and the SSH signer,
// and allocates concurrency semaphores upfront.
func NewServer(opts Options) (*Server, error) {
	keys := opts.HostKeys
	if keys == nil {
		keys = GitHubHostKeys
	}
	if len(keys) == 0 {
		return nil, errors.New("sshgate: at least one host key is required")
	}
	pinned := make([]ssh.PublicKey, 0, len(keys))
	algs := make([]string, 0, len(keys))
	for _, k := range keys {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k))
		if err != nil {
			return nil, fmt.Errorf("sshgate: parse host key: %w", err)
		}
		pinned = append(pinned, pk)
		algs = append(algs, pk.Type())
	}
	var sshSigner ssh.Signer
	if opts.Signer != nil {
		var err error
		if sshSigner, err = ssh.NewSignerFromSigner(opts.Signer); err != nil {
			return nil, fmt.Errorf("sshgate: wrap SSH signer: %w", err)
		}
	}
	rawGitURL := DefaultGitURL
	if opts.GitURL != "" {
		rawGitURL = strings.TrimRight(opts.GitURL, "/")
	}
	gitBase, err := url.Parse(rawGitURL)
	if err != nil {
		return nil, fmt.Errorf("sshgate: parse git URL: %w", err)
	}
	addrs := slices.Clone(opts.Addrs)
	if addrs == nil {
		addrs = slices.Clone(GitHubAddrs)
	}
	if len(addrs) == 0 {
		return nil, errors.New("sshgate: at least one SSH address is required")
	}
	log := opts.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	permitted := opts.Permitted
	if permitted == nil {
		permitted = func(peer.Peer) bool { return false }
	}
	ledger := opts.Ledger
	if ledger == nil {
		ledger = OpenLedger("")
	}
	lim := opts.Limits.withDefaults()
	checks := opts.PackChecks
	if checks == nil {
		checks = make(chan struct{}, lim.Checks)
	}
	fetches := opts.Fetches
	if fetches == nil {
		fetches = make(chan struct{}, lim.Anonymous)
	}
	return &Server{
		cfg:         opts.Config.Snapshot(),
		sshSigner:   sshSigner,
		ledger:      ledger,
		ownPR:       opts.OwnPR,
		spool:       opts.Spool,
		log:         log,
		permitted:   permitted,
		addrs:       addrs,
		pinnedKeys:  pinned,
		hostKeyAlgs: algs,
		currentName: opts.CurrentName,
		gitBase:     gitBase,
		limits:      lim,
		checks:      checks,
		anonymous:   fetches,
	}, nil
}

// Serve answers connections on ln until it closes.
func (s *Server) Serve(ln net.Listener) error {
	ln = admit.Limit(ln, "ssh", s.limits.Conns, s.log, func(c net.Conn) {
		_ = wire.WriteFrame(c, wire.FrameStderr, []byte("hallpass: the broker is handling too many git connections; try again\n"))
		_ = wire.WriteFrame(c, wire.FrameExit, []byte{1})
	})
	return admit.Serve(ln, s.handle)
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	lim := s.limits
	// peer.Of needs the Unix socket itself, so wrap only after it.
	p := peer.Of(conn)
	// The header comes first and is small, so all of it gets HeaderWait,
	// however slowly it trickles in; the transfer after it gets Idle.
	ic := newIdleConn(conn, 0)
	_ = conn.SetDeadline(time.Now().Add(lim.HeaderWait))
	conn = ic
	log := s.log.With("via", "ssh", "uid", p.UID, "pid", p.PID, "procs", p.Procs)
	o := &out{w: conn, advise: s.cfg.Advise}
	fail := func(msg string, attrs ...any) {
		msg = s.cfg.Advise(msg)
		log.Warn("refused", append([]any{"reason", msg}, attrs...)...)
		o.say(msg)
		_ = o.frame(wire.FrameExit, []byte{1})
	}
	if !s.permitted(p) {
		fail("this uid may not use hallpass")
		return
	}
	in := bufio.NewReader(conn)
	line, err := in.ReadSlice('\n')
	if err != nil {
		// The deadline may have passed, and the answer needs a little more.
		_ = ic.SetDeadline(time.Now().Add(time.Second))
		fail("malformed request")
		return
	}
	ic.setIdle(lim.Idle)
	var h wire.SSHHeader
	if err := json.Unmarshal(line, &h); err != nil {
		fail("malformed request")
		return
	}
	repo, err := gitref.ParseRepo(h.Repo)
	if err != nil || (h.Service != "git-upload-pack" && h.Service != "git-receive-pack") {
		fail("hallpass only runs git fetch and push over SSH")
		return
	}
	log = log.With("repo", repo.String(), "op", strings.TrimPrefix(h.Service, "git-"))
	write := h.Service == "git-receive-pack"
	// check returns the allowlist's rule for repo, or why it refuses repo.
	check := func(repo gitref.Repo) (config.Rule, string) {
		rule, ok := s.cfg.Allowed(repo)
		switch {
		case !ok:
			return rule, repo.String() + " isn't in hallpass's allowlist. To allow it: sudo /opt/hallpass/bin/hallpass allow " + repo.String()
		case write && !rule.Write:
			return rule, "agents may only read " + repo.String()
		}
		return rule, ""
	}
	rule, why := check(repo)
	if _, listed := s.cfg.Allowed(repo); !listed && !write && s.cfg.Anonymous(&repo) {
		s.serveAnonymous(repo, h.GitProtocol, why, in, o, log, fail, lim.Idle)
		return
	}
	switch {
	case why != "":
		fail(why)
		return
	case s.sshSigner == nil:
		fail("this machine has no SSH key. Create one: sudo /opt/hallpass/bin/hallpass ssh-key create")
		return
	}
	if s.currentName != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cur, err := s.currentName(ctx, repo)
		cancel()
		if err != nil {
			fail("couldn't check " + repo.String() + "'s current name with GitHub: " + err.Error())
			return
		}
		// The gate follows a rename or transfer only when the allowlist
		// covers both names. It then asks GitHub for the new name under the
		// new name's rule, so what reaches GitHub is what was checked.
		if !strings.EqualFold(cur.String(), repo.String()) {
			curRule, why := check(cur)
			if why != "" {
				fail(repo.String() + " is now " + cur.String() + " on GitHub, and hallpass checks both names: " + why)
				return
			}
			log = log.With("now", cur.String())
			repo, rule = cur, curRule
		}
	}

	client, upConn, _, err := s.dial(lim.Idle)
	if err != nil {
		fail("couldn't reach GitHub over SSH: "+err.Error(), "err", err)
		return
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		fail("couldn't open an SSH session: " + err.Error())
		return
	}
	defer sess.Close()
	if wantsV2(h.GitProtocol) {
		_ = sess.Setenv("GIT_PROTOCOL", "version=2")
	}
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	sess.Stderr = o.writer(wire.FrameStderr)
	if err := sess.Start(fmt.Sprintf("%s '%s/%s.git'", h.Service, repo.Owner, repo.Name)); err != nil {
		fail("GitHub refused the command: " + err.Error())
		return
	}

	if write {
		switch s.relayPush(client, upConn, repo, rule, in, stdin, stdout, o, log, p.Procs) {
		case pushRefused:
			_ = o.frame(wire.FrameExit, []byte{0})
			return
		case pushFailed:
			_ = o.frame(wire.FrameExit, []byte{1})
			return
		case pushForwarded:
		}
	} else {
		go func() {
			_, _ = io.Copy(stdin, in)
			stdin.Close()
		}()
		_, _ = io.Copy(o.writer(wire.FrameStdout), stdout)
	}
	code := byte(0)
	if err := sess.Wait(); err != nil {
		if ee, ok := errors.AsType[*ssh.ExitError](err); ok {
			code = byte(ee.ExitStatus()) //nolint:gosec // ssh exit statuses are 0-255
		} else {
			code = 1
		}
	}
	_ = o.frame(wire.FrameExit, []byte{code})
	log.Info("allowed", "exit", code)
}
