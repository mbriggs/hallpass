package sshgate

import (
	"bufio"
	"bytes"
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
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/gitpolicy"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/op"
	"github.com/mbriggs/hallpass/internal/peer"
	"github.com/mbriggs/hallpass/internal/wire"
)

// GitHubHostKeys are the keys GitHub publishes at api.github.com/meta. The
// broker talks to nothing else. ssh.github.com:443 presents the same keys.
var GitHubHostKeys = []string{
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
	"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
	"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
}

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
	slots     chan struct{}
	checks    chan struct{}
	anonymous chan struct{}

	mu sync.Mutex
	// last is the address the last connection reached, tried first next
	// time, so a network that blocks port 22 waits on it only once.
	last string
}

// GitHubAddrs are where GitHub serves SSH, in the order the broker tries
// them: port 22, then port 443 for networks that block 22.
var GitHubAddrs = []string{"github.com:22", "ssh.github.com:443"}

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
		slots:       make(chan struct{}, lim.Conns),
		checks:      make(chan struct{}, lim.Checks),
		anonymous:   make(chan struct{}, lim.Anonymous),
	}, nil
}

func (s *Server) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case s.slots <- struct{}{}:
			go func() {
				defer func() { <-s.slots }()
				s.handle(c)
			}()
		default:
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				s.log.Warn("refused", "via", "ssh", "reason", "too many git connections")
				_ = wire.WriteFrame(c, wire.FrameStderr, []byte("hallpass: the broker is handling too many git connections; try again\n"))
				_ = wire.WriteFrame(c, wire.FrameExit, []byte{1})
			}()
		}
	}
}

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

// out serializes frames from the goroutines relaying stdout and stderr.
type out struct {
	mu sync.Mutex
	w  io.Writer
}

// frame writes data in as many frames as it takes, since GitHub's ref list
// for a repo with many refs can outgrow the largest frame ReadFrame takes.
func (o *out) frame(kind byte, data []byte) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for {
		c := min(len(data), 64<<10)
		if err := wire.WriteFrame(o.w, kind, data[:c]); err != nil {
			return err
		}
		if data = data[c:]; len(data) == 0 {
			return nil
		}
	}
}

func (o *out) writer(kind byte) io.Writer {
	return frameFunc(func(p []byte) error { return o.frame(kind, p) })
}

type frameFunc func([]byte) error

func (f frameFunc) Write(p []byte) (int, error) {
	if err := f(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	lim := s.limits
	// peer.Of needs the Unix socket itself, so wrap only after it.
	p := peer.Of(conn)
	// The header comes first and is small, so it gets HeaderWait; the
	// transfer after it gets Idle.
	ic := newIdleConn(conn, lim.HeaderWait)
	conn = ic
	log := s.log.With("via", "ssh", "uid", p.UID, "pid", p.PID, "procs", p.Procs)
	o := &out{w: conn}
	fail := func(msg string, attrs ...any) {
		log.Warn("refused", append([]any{"reason", msg}, attrs...)...)
		_ = o.frame(wire.FrameStderr, []byte("hallpass: "+msg+"\n"))
		_ = o.frame(wire.FrameExit, []byte{1})
	}
	if !s.permitted(p) {
		fail("this uid may not use hallpass")
		return
	}
	in := bufio.NewReader(conn)
	line, err := in.ReadSlice('\n')
	ic.setTimeout(lim.Idle)
	if err != nil {
		fail("malformed request")
		return
	}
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

// serveAnonymous serves a fetch of a repo the allowlist doesn't cover,
// without a credential. why is the allowlist's refusal.
func (s *Server) serveAnonymous(repo gitref.Repo, gitProtocol, why string, in *bufio.Reader, o *out, log *slog.Logger, fail func(string, ...any), idle time.Duration) {
	if !wantsV2(gitProtocol) {
		fail("hallpass fetches repos outside the allowlist without a credential only over git protocol v2, and this git asked for an older one. Run it with git -c protocol.version=2. " + why)
		return
	}
	select {
	case s.anonymous <- struct{}{}:
		defer func() { <-s.anonymous }()
	default:
		fail("the broker is handling too many fetches without a credential; try again")
		return
	}
	now, err := s.fetchAnonymous(repo, why, in, o.writer(wire.FrameStdout), idle)
	log = log.With("anonymous", true)
	if now != repo {
		log = log.With("now", now.String())
	}
	if err != nil {
		log.Warn("refused", "reason", err.Error())
		_ = o.frame(wire.FrameStderr, []byte("hallpass: "+err.Error()+"\n"))
		_ = o.frame(wire.FrameExit, []byte{1})
		return
	}
	_ = o.frame(wire.FrameExit, []byte{0})
	log.Info("allowed", "exit", 0)
}

type pushOutcome uint8

const (
	pushForwarded pushOutcome = iota
	pushRefused
	pushFailed
)

type defaultRef struct {
	name string
	head gitref.OID
}

// relayPush runs a receive-pack exchange, checking the push before any of it
// reaches GitHub. It returns pushRefused when it sent a report-status refusal
// itself (git exits 0 from receive-pack and reports ng lines), pushFailed on a
// transport or malformed-protocol error (non-zero exit), and pushForwarded when
// the push went to GitHub.
func (s *Server) relayPush(client *ssh.Client, upConn *idleConn, repo gitref.Repo, rule config.Rule, in *bufio.Reader, stdin io.WriteCloser, stdout io.Reader, o *out, log *slog.Logger, procs string) pushOutcome {
	// failed answers git when the push can't go on for a reason that isn't
	// a refusal: GitHub or the network failed it.
	failed := func(msg string) pushOutcome {
		log.Warn("failed", "reason", msg)
		_ = o.frame(wire.FrameStderr, []byte("hallpass: "+msg+"\n"))
		return pushFailed
	}
	up := bufio.NewReader(stdout)
	adv, err := readAdvertisement(up)
	if err != nil {
		return failed("couldn't read GitHub's ref list: " + err.Error())
	}
	_ = o.frame(wire.FrameStdout, noThin(adv))

	// Ask for the default branch while git sends its commands, so the round
	// trip to GitHub overlaps with git's.
	type branch struct {
		ref defaultRef
		err error
	}
	defCh := make(chan branch, 1)
	go func() {
		ref, err := s.defaultBranch(client, repo)
		defCh <- branch{ref, err}
	}()

	push, err := gitpolicy.ReadPush(in)
	if err != nil {
		log.Warn("refused", "reason", err.Error())
		_ = o.frame(wire.FrameStderr, []byte("hallpass: "+err.Error()+"\n"))
		return pushFailed
	}
	if push.Probe || len(push.Updates) == 0 {
		_, _ = stdin.Write([]byte("0000"))
		stdin.Close()
		_, _ = io.Copy(o.writer(wire.FrameStdout), up)
		return pushForwarded
	}
	def := <-defCh
	if def.err != nil {
		return failed("couldn't check the default branch: " + def.err.Error())
	}
	shared := make(map[string]bool)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	check := func(def string, allowNewShares bool) map[string]string {
		shareFn := func(u gitpolicy.RefUpdate) bool { return shared[u.Ref] }
		if allowNewShares {
			shareFn = func(u gitpolicy.RefUpdate) bool {
				if rule.Ops.Has(op.PushAny) || (rule.Ops.Has(op.PushMine) && s.ownPR != nil && s.ownPR(ctx, repo, u.Branch(), u.Old.String())) {
					shared[u.Ref] = true
					return true
				}
				return false
			}
		}
		return gitpolicy.CheckPush(push, gitpolicy.Branches{
			Share:     shareFn,
			Default:   def,
			Ops:       rule.Ops,
			Protected: s.cfg.ProtectedBranches(),
			Tip:       func(b string) gitref.OID { return s.ledger.Tip(repo, b) },
			Repo:      repo,
		})
	}
	refused := check(def.ref.name, true)
	for ref, why := range stale(push, adv) {
		if _, ok := refused[ref]; !ok {
			refused[ref] = why
		}
	}
	refuse := func(refused map[string]string) pushOutcome {
		log.Warn("refused", append([]any{"reason", "push"}, refusalAttrs(refused)...)...)
		// git reads the answer after it sends the pack, so take the pack
		// first. Nothing of it goes to GitHub. A push of only deletes has
		// no pack, and git waits for the answer with stdin still open.
		if push.HasPack() {
			_, _ = io.Copy(io.Discard, io.LimitReader(in, 1<<30))
		}
		_ = o.frame(wire.FrameStdout, gitpolicy.RefusePush(push, refused))
		return pushRefused
	}
	if !push.Reports() {
		// GitHub's report is the broker's only record of what a push
		// changed. git always asks for it.
		msg := "hallpass logs what GitHub does with each ref, and this client didn't ask GitHub to report it. git does, with report-status"
		refuse(all(push, msg))
		_ = o.frame(wire.FrameStderr, []byte("hallpass: "+msg+"\n"))
		return pushFailed
	}
	if len(refused) > 0 {
		return refuse(refused)
	}

	// GitHub doesn't stop SSH pushes that change workflows, so the broker
	// reads the pack and checks before sending any of it. The pack waits on
	// disk meanwhile.
	var pack *spooled
	if push.HasPack() {
		// Suspend the upstream SSH idle timer while intentionally withholding
		// data from GitHub during client spooling and local pack inspection;
		// the client's own idleConn still cuts silent uploaders.
		upConn.setIdle(0)
		var err error
		if pack, err = s.spool.take(in); err != nil {
			upConn.setIdle(s.limits.Idle)
			if errors.Is(err, errPackLarge) || errors.Is(err, errSpoolFull) || errors.Is(err, errNoSpool) {
				return refuse(all(push, err.Error()))
			}
			// Client read error (e.g. idle timeout or disconnect): do not drain
			// in again through refuse, which would re-arm idleConn.
			return failed("couldn't read this push: " + err.Error())
		}
		defer pack.release()
		refused, newDef, err := s.checkAndConfirmPack(pack, push, adv, def.ref, rule, shared, check, client, upConn, repo)
		upConn.setIdle(s.limits.Idle)
		if err != nil {
			return refuse(all(push, err.Error()))
		}
		if len(refused) > 0 {
			return refuse(refused)
		}
		def.ref = newDef
		if err := pack.rewind(); err != nil {
			return failed("hallpass couldn't read this push back from disk: " + err.Error())
		}
	}

	// PRs may have closed or moved while the pack was streaming.
	if len(shared) > 0 && !rule.Ops.Has(op.PushAny) {
		recheck, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		for _, u := range push.Updates {
			if shared[u.Ref] && !s.ownPR(recheck, repo, u.Branch(), u.Old.String()) {
				return refuse(all(push, "could not reconfirm your open PR at the shared branch tip"))
			}
		}
	}
	// Logged before any of it goes, so the log holds what was sent even if
	// the broker stops before GitHub answers.
	log.Info("forwarded", sent(push)...)
	_, _ = stdin.Write(push.Raw)
	if pack != nil {
		_, _ = io.Copy(stdin, pack)
		// GitHub can take a while to answer a large push, so free the
		// disk now.
		pack.release()
	}
	go func() {
		_, _ = io.Copy(stdin, in)
		stdin.Close()
	}()
	// The client may hang up before GitHub answers, and the push lands all
	// the same. So the answer is read to its end whether or not the client
	// is still there to take it.
	report := &reportCapture{sideBand: push.SideBand(), max: 1 << 20}
	_, _ = io.Copy(io.MultiWriter(report, &lenient{w: o.writer(wire.FrameStdout)}), up)
	rep := gitpolicy.ReportStatus(report.Bytes(), push.SideBand())
	if !rep.Answered {
		log.Warn("failed", "reason", "GitHub's answer to this push didn't arrive, so hallpass can't say which refs it applied")
		return pushForwarded
	}
	accepted := rep.Accepted
	// Record where each accepted branch now points, so agents can go on
	// from there and from nowhere else. The default branch stays out:
	// push.default governs it, not the ledger.
	for _, ref := range accepted {
		for _, u := range push.Updates {
			if shared[ref] || u.Ref != ref || u.Branch() == "" || strings.EqualFold(u.Branch(), def.ref.name) {
				continue
			}
			tip := u.New
			if u.Delete() {
				tip = gitref.ZeroOID
			}
			if err := s.ledger.Record(repo, u.Branch(), tip, procs); err != nil {
				log.Error("ledger write failed; after a restart agents can't update this branch", "branch", u.Branch(), "err", err)
			}
		}
	}
	logReport(log, rep)
	return pushForwarded
}

// checkAndConfirmPack reads a spooled pack, verifies fast-forward ancestry and
// workflows/protected paths, then re-checks the default branch while holding
// the parsed pack so that if the default branch or its head moved while the
// pack streamed or during a workflow fetch, both CheckPush and WorkflowChanges
// are re-verified against the current default baseline.
func (s *Server) checkAndConfirmPack(
	pack io.Reader,
	push gitpolicy.Push,
	adv []byte,
	def defaultRef,
	rule config.Rule,
	shared map[string]bool,
	check func(string, bool) map[string]string,
	client *ssh.Client,
	upConn *idleConn,
	repo gitref.Repo,
) (map[string]string, defaultRef, error) {
	t := time.NewTimer(s.limits.CheckWait)
	defer t.Stop()
	select {
	case s.checks <- struct{}{}:
	case <-t.C:
		return nil, def, errors.New("the broker is checking too many pushes; try again")
	}
	defer func() { <-s.checks }()
	p, err := gitpolicy.ReadPack(pack)
	if err != nil {
		return nil, def, err
	}
	if !rule.Ops.Has(op.PushRewrite) {
		for _, u := range push.Updates {
			if shared[u.Ref] && !u.Delete() && !gitpolicy.FastForward(p.Objects, u) {
				return nil, def, errors.New("cannot prove a fast-forward from the shared branch tip in this pack; rewriting shared branches requires push.rewrite")
			}
		}
	}
	// Restore the upstream idle deadline before issuing SSH requests to GitHub.
	upConn.setIdle(s.limits.Idle)
	fetch := func(commits []gitref.OID) (map[gitref.OID]gitpolicy.Object, error) {
		return fetchTrees(client, repo, commits)
	}
	checkedHead := refOID(adv, "refs/heads/"+def.name)
	if checkedHead.IsZero() {
		checkedHead = def.head
	}
	refused, err := gitpolicy.WorkflowChanges(p, push.Updates, checkedHead, rule.Paths, fetch)
	if err != nil {
		return nil, def, errors.New("hallpass couldn't check this push for workflow changes: " + err.Error())
	}
	if len(refused) > 0 {
		return refused, def, nil
	}
	// The client decides how long its pack takes, and the default branch
	// (or its head) can change meanwhile or during a re-check's blobless fetch.
	// Confirm until the default branch and head are stable, up to a small bound.
	const maxDefaultRechecks = 3
	for range maxDefaultRechecks {
		cur, err := s.defaultBranch(client, repo)
		if err != nil {
			return nil, def, errors.New("hallpass couldn't check the default branch: " + err.Error())
		}
		nameChanged := cur.name != def.name
		headChanged := cur.head != checkedHead
		if !nameChanged && !headChanged {
			return nil, cur, nil
		}
		if nameChanged {
			// Only previously inspected exceptions may survive a change of default.
			if refused := check(cur.name, false); len(refused) > 0 {
				return refused, cur, nil
			}
		}
		def = cur
		refused, err := gitpolicy.WorkflowChanges(p, push.Updates, cur.head, rule.Paths, fetch)
		if err != nil {
			return nil, cur, errors.New("hallpass couldn't check this push for workflow changes: " + err.Error())
		}
		if len(refused) > 0 {
			return refused, cur, nil
		}
		checkedHead = cur.head
	}
	return nil, def, errors.New("the default branch kept changing while hallpass checked this push; try again")
}

func all(p gitpolicy.Push, reason string) map[string]string {
	m := map[string]string{}
	for _, u := range p.Updates {
		m[u.Ref] = reason
	}
	return m
}

// stale refuses each command that doesn't start from where GitHub's ref
// list has its ref: an update or delete whose old commit isn't the ref's,
// and a create of a ref that exists. git takes the old commit from that
// list, so its pushes always match. The ledger check passes a command
// whose old commit is the one agents last pushed, and counts on GitHub to
// apply it only while the branch still points there. receive-pack doesn't
// compare a delete's old commit once that commit is gone from the repo, so
// a delete could remove a branch the user has since made their own. The
// broker compares it here and doesn't count on GitHub to.
func stale(p gitpolicy.Push, adv []byte) map[string]string {
	refused := map[string]string{}
	for _, u := range p.Updates {
		at := refOID(adv, u.Ref)
		switch {
		case u.Create() && !at.IsZero():
			refused[u.Ref] = "GitHub already has this branch; fetch and push again"
		case !u.Create() && at.IsZero():
			refused[u.Ref] = "GitHub doesn't have this branch; fetch and push again"
		case !u.Create() && at != u.Old:
			refused[u.Ref] = "this push starts from " + u.Old.Short() + ", and GitHub has the branch at " + at.Short() + "; fetch and push again"
		}
	}
	return refused
}

// refOID finds ref's commit in a ref list, or gitref.ZeroOID when the list
// doesn't have it, as for an empty repo.
func refOID(adv []byte, ref string) gitref.OID {
	r := bufio.NewReader(bytes.NewReader(adv))
	for {
		line, kind, err := pkt(r)
		if err != nil || kind == flush {
			return gitref.ZeroOID
		}
		if oid, ok := matchRefLine(line, ref); ok {
			return oid
		}
	}
}

func matchRefLine(line []byte, ref string) (gitref.OID, bool) {
	line, _, _ = bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte{0})
	oidBytes, name, ok := bytes.Cut(line, []byte(" "))
	if ok && string(name) == ref {
		if parsed, err := gitref.ParseOIDBytes(oidBytes); err == nil {
			return parsed, true
		}
	}
	return gitref.ZeroOID, false
}

// maxAdvertisement bounds the total receive-pack ref list buffered in memory
// so a hostile or broken upstream cannot exhaust memory.
const maxAdvertisement = 16 << 20

// maxDefaultStream bounds total bytes streamed while scanning upload-pack's
// advertisement for HEAD and its target ref in O(1) memory.
const maxDefaultStream = 256 << 20

// readAdvertisement reads receive-pack's ref list, up to its flush packet.
func readAdvertisement(r *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		n, err := parsePktLen(hdr)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			if buf.Len()+4 > maxAdvertisement {
				return nil, errors.New("ref list is too large")
			}
			buf.Write(hdr[:])
			return buf.Bytes(), nil
		}
		if n < 4 || n > 65520 {
			return nil, errors.New("malformed pkt-line")
		}
		if buf.Len()+n > maxAdvertisement {
			return nil, errors.New("ref list is too large")
		}
		buf.Write(hdr[:])
		if _, err := io.CopyN(&buf, r, int64(n-4)); err != nil {
			return nil, err
		}
	}
}

// defaultBranch reads HEAD's target and its commit OID from upload-pack's ref
// list, on a second session over the same connection. name is "" only for an
// empty repo.
func (s *Server) defaultBranch(client *ssh.Client, repo gitref.Repo) (defaultRef, error) {
	sess, err := client.NewSession()
	if err != nil {
		return defaultRef{}, err
	}
	defer sess.Close()
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Start(fmt.Sprintf("git-upload-pack '%s/%s.git'", repo.Owner, repo.Name)); err != nil {
		return defaultRef{}, err
	}
	ref, err := readDefaultRef(bufio.NewReader(stdout))
	_, _ = stdin.Write([]byte("0000"))
	stdin.Close()
	if err != nil {
		return defaultRef{}, err
	}
	return ref, nil
}

// readDefaultRef streams upload-pack's ref advertisement one pkt-line at a
// time in O(1) memory, returning HEAD's target branch and commit OID. It stops
// as soon as both are found so repos with huge refs/pull/* lists do not need
// to be buffered or scanned past refs/heads/. A list with no HEAD is an empty
// repo only when it lists no refs either.
func readDefaultRef(r *bufio.Reader) (defaultRef, error) {
	var (
		name     string
		haveName bool
		head     gitref.OID
		sawRef   bool
		total    int64
		lineBuf  []byte
	)
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return defaultRef{}, err
		}
		n, err := parsePktLen(hdr)
		if err != nil {
			return defaultRef{}, err
		}
		if n == 0 {
			break
		}
		if n < 4 || n > 65520 {
			return defaultRef{}, errors.New("malformed pkt-line")
		}
		total += int64(n)
		if total > maxDefaultStream {
			return defaultRef{}, errors.New("ref list is too large")
		}
		payloadLen := n - 4
		if cap(lineBuf) < payloadLen {
			lineBuf = make([]byte, payloadLen)
		} else {
			lineBuf = lineBuf[:payloadLen]
		}
		if _, err := io.ReadFull(r, lineBuf); err != nil {
			return defaultRef{}, err
		}
		if !haveName {
			if _, after, ok := bytes.Cut(lineBuf, []byte("symref=HEAD:refs/heads/")); ok {
				end := bytes.IndexAny(after, " \n\x00")
				if end < 0 {
					end = len(after)
				}
				if end == 0 {
					return defaultRef{}, errors.New("GitHub's ref list names an empty default branch")
				}
				name = string(after[:end])
				haveName = true
			}
		}
		if bytes.Contains(lineBuf, []byte(" refs/")) {
			sawRef = true
		}
		if haveName && head.IsZero() {
			if oid, ok := matchRefLine(lineBuf, "refs/heads/"+name); ok {
				head = oid
				return defaultRef{name: name, head: head}, nil
			}
		}
	}
	if !haveName {
		if sawRef {
			return defaultRef{}, errors.New("GitHub's ref list has branches but no default branch")
		}
		return defaultRef{}, nil
	}
	return defaultRef{name: name, head: head}, nil
}

// headBranch reads the default branch from an upload-pack ref list.
func headBranch(adv []byte) (string, error) {
	ref, err := readDefaultRef(bufio.NewReader(bytes.NewReader(adv)))
	return ref.name, err
}

// Check confirms GitHub accepts the key, and says which address it reached.
// GitHub answers a session with no command by greeting the account the key
// belongs to, and then closing it.
func (s *Server) Check() (login, addr string, err error) {
	client, _, addr, err := s.dial(s.limits.FullDial)
	if err != nil {
		return "", "", err
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", "", err
	}
	defer sess.Close()
	// Read the channel's streams directly. They work whether or not GitHub
	// answers the shell request before closing, and each has one reader.
	// Sharing one buffer between the session's stdout and stderr copiers
	// raced, and lost the greeting about half the time.
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return "", "", err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		return "", "", err
	}
	go func() { _, _ = io.Copy(io.Discard, stdout) }()
	_ = sess.Shell()
	// "Hi mbriggs! You've successfully authenticated, but GitHub does not
	// provide shell access."
	b, err := io.ReadAll(io.LimitReader(stderr, 4096))
	if err != nil {
		return "", "", err
	}
	msg := string(b)
	if name, _, ok := strings.Cut(strings.TrimPrefix(msg, "Hi "), "!"); ok && strings.HasPrefix(msg, "Hi ") {
		return name, addr, nil
	}
	return "", "", fmt.Errorf("GitHub didn't recognize the key: %s", strings.TrimSpace(msg))
}

// dial connects to the first of the addresses that completes the SSH
// handshake, starting with the one that worked last. It moves on when the
// connection fails, goes silent, or doesn't speak SSH. Once an address has
// presented a host key, its answer stands: a key that doesn't match, or
// GitHub refusing the broker's key, is the error the caller gets.
func (s *Server) dial(idle time.Duration) (*ssh.Client, *idleConn, string, error) {
	if s.sshSigner == nil {
		return nil, nil, "", errors.New("this machine has no SSH key")
	}
	cfg := &ssh.ClientConfig{
		User:              "git",
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(s.sshSigner)},
		HostKeyAlgorithms: s.hostKeyAlgs,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			for _, pk := range s.pinnedKeys {
				if bytes.Equal(pk.Marshal(), key.Marshal()) {
					return nil
				}
			}
			return errors.New("GitHub's host key doesn't match the keys GitHub publishes")
		},
	}
	addrs := s.order()
	var failed []string
	for i, addr := range addrs {
		timeout := s.limits.FullDial
		if i < len(addrs)-1 {
			timeout = s.limits.QuickDial
		}
		client, upConn, answered, err := handshake(addr, timeout, idle, cfg)
		if err != nil {
			if answered {
				return nil, nil, "", err
			}
			failed = append(failed, err.Error())
			continue
		}
		s.reached(addr)
		return client, upConn, addr, nil
	}
	return nil, nil, "", errors.New(strings.Join(failed, "; "))
}

// handshake connects to addr and runs the SSH handshake within budget, then
// switches the connection to an idle timeout so long transfers keep going while
// silent peers are cut. answered says the address presented a host key before
// err, so err is its verdict on the host key or the broker's key, not a network
// fault another address might avoid.
func handshake(addr string, budget, idle time.Duration, cfg *ssh.ClientConfig) (client *ssh.Client, upConn *idleConn, answered bool, err error) {
	deadline := time.Now().Add(budget)
	conn, err := (&net.Dialer{Deadline: deadline}).Dial("tcp", addr)
	if err != nil {
		return nil, nil, false, err
	}
	var presented atomic.Bool
	attempt := *cfg
	attempt.HostKeyCallback = func(host string, remote net.Addr, key ssh.PublicKey) error {
		presented.Store(true)
		return cfg.HostKeyCallback(host, remote, key)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, nil, false, err
	}
	ic := newIdleConn(conn, 0)
	c, chans, reqs, err := ssh.NewClientConn(ic, addr, &attempt)
	if err != nil {
		conn.Close()
		if !presented.Load() {
			err = fmt.Errorf("%s: %w", addr, err)
		}
		return nil, nil, presented.Load(), err
	}
	ic.setIdle(idle)
	return ssh.NewClient(c, chans, reqs), ic, true, nil
}

// order lists the addresses to try, the one that worked last first.
func (s *Server) order() []string {
	addrs := s.addrs
	s.mu.Lock()
	last := s.last
	s.mu.Unlock()
	i := slices.Index(addrs, last)
	if i <= 0 {
		return addrs
	}
	return append([]string{last}, slices.Delete(slices.Clone(addrs), i, i+1)...)
}

// reached records addr as the one to try first, and logs when that changes.
func (s *Server) reached(addr string) {
	s.mu.Lock()
	changed := s.last != addr
	s.last = addr
	s.mu.Unlock()
	if changed {
		s.log.Info("reaching GitHub over SSH", "addr", addr)
	}
}

// lenient writes to w until a write fails, then takes the rest and drops
// it, so a copy to several writers goes on after one of them is gone.
type lenient struct {
	w      io.Writer
	failed bool
}

func (l *lenient) Write(p []byte) (int, error) {
	if !l.failed {
		if _, err := l.w.Write(p); err != nil {
			l.failed = true
		}
	}
	return len(p), nil
}
