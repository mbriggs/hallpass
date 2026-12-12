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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/github"
	"github.com/mbriggs/hallpass/internal/op"
	"github.com/mbriggs/hallpass/internal/peer"
	"github.com/mbriggs/hallpass/internal/policy"
)

// GitHubHostKeys are the keys GitHub publishes at api.github.com/meta. The
// broker talks to nothing else. ssh.github.com:443 presents the same keys.
var GitHubHostKeys = []string{
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
	"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
	"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCj7ndNxQowgcQnjshcLrqPEiiphnt+VTTvDP6mHBL9j1aNUkY4Ue1gvwnGLVlOhGeYrnZaMgRK6+PKCUXaDbC7qtbW8gIkhL7aGCsOr/C56SJMy/BCZfxd1nWzAOxSDPgVsmerOBYfNqltV9/hWCqBywINIR+5dIg6JTJ72pcEpEjcYgXkE2YEFXV1JHnsKgbLWNlhScqb2UmyRkQyytRLtL+38TGxkxCflmO+5Z8CSSNY7GidjMIZ7Q4zMjA2n1nGrlTDkzwDCsw+wqFPGQA179cnfGWOWRVruj16z6XyvxvjJwbz0wQZ75XK5tKSb7FNyeIEs4TT4jk+S4dhPeAUC5y+bDYirYgM4GC7uEnztnZyaVWQ7B381AK4Qdrwt51ZqExKbQpTUNn+EjqoTwvqNj4kqx5QUCI0ThS/YkOxJCXmPUWZbhjpCg56i+2aB6CmK2JGhn57K5mj0MNdBXA4/WnwH6XoPWJzK5Nyu2zB3nAZp+S5hpQs+p1vN1/wsjk=",
}

// Server serves the SSH socket.
type Server struct {
	Config *config.Config
	Signer crypto.Signer
	Ledger *Ledger
	OwnPR  func(context.Context, github.Repo, string, string) bool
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
	CurrentName func(context.Context, github.Repo) (github.Repo, error)
	// GitURL is where the gate fetches repos outside the allowlist, without
	// a credential. It defaults to DefaultGitURL; tests point it at a local
	// server.
	GitURL string

	limits limits
	// checks holds a slot for each push the gate is checking.
	checks chan struct{}
	// anonymous holds a slot for each fetch without a credential.
	anonymous chan struct{}

	mu sync.Mutex
	// last is the address the last connection reached, tried first next
	// time, so a network that blocks port 22 waits on it only once.
	last string
}

// GitHubAddrs are where GitHub serves SSH, in the order the broker tries
// them: port 22, then port 443 for networks that block 22.
var GitHubAddrs = []string{"github.com:22", "ssh.github.com:443"}

// An address that has another after it gets quickDial to connect and finish
// the SSH handshake; the last one tried gets fullDial. Tests shorten them.
var (
	quickDial = 5 * time.Second
	fullDial  = 20 * time.Second
)

// limits bounds the gate's connections: how many it serves at once, how
// long a client has to send its header, and how long a connection may go
// with nothing moving in either direction. It also bounds how many pushes
// the gate checks at once, since each check can hold about 2 GB, and how
// long a push waits for its turn, and how many of the connections may be
// fetches without a credential, so those leave room for the allowlist's
// repos. Zero fields take the defaults; tests set tighter ones.
type limits struct {
	conns      int
	headerWait time.Duration
	idle       time.Duration
	checks     int
	checkWait  time.Duration
	anonymous  int
}

func (l limits) withDefaults() limits {
	if l.conns == 0 {
		l.conns = 64
	}
	if l.headerWait == 0 {
		l.headerWait = 10 * time.Second
	}
	if l.idle == 0 {
		l.idle = 10 * time.Minute
	}
	if l.checks == 0 {
		l.checks = 1
	}
	if l.checkWait == 0 {
		l.checkWait = 2 * time.Minute
	}
	if l.anonymous == 0 {
		l.anonymous = 16
	}
	return l
}

func (s *Server) Serve(ln net.Listener) error {
	lim := s.limits.withDefaults()
	slots := make(chan struct{}, lim.conns)
	s.checks = make(chan struct{}, lim.checks)
	s.anonymous = make(chan struct{}, lim.anonymous)
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				s.handle(c, lim)
			}()
		default:
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				s.Log.Warn("refused", "via", "ssh", "reason", "too many git connections")
				_ = WriteFrame(c, FrameStderr, []byte("hallpass: the broker is handling too many git connections; try again\n"))
				_ = WriteFrame(c, FrameExit, []byte{1})
			}()
		}
	}
}

// idleConn pushes its deadline forward by timeout on every read and write,
// so a long clone keeps going while a connection where nothing moves is
// cut. SetDeadline moves the deadline of a read or write already waiting,
// so traffic either way keeps both alive.
type idleConn struct {
	net.Conn
	timeout time.Duration
}

func (c *idleConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetDeadline(time.Now().Add(c.timeout))
	return c.Conn.Read(p)
}

func (c *idleConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetDeadline(time.Now().Add(c.timeout))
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
		if err := WriteFrame(o.w, kind, data[:c]); err != nil {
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

func (s *Server) handle(conn net.Conn, lim limits) {
	defer conn.Close()
	// peer.Of needs the Unix socket itself, so wrap only after it.
	p := peer.Of(conn)
	// The header comes first and is small, so it gets headerWait; the
	// transfer after it gets idle.
	ic := &idleConn{Conn: conn, timeout: lim.headerWait}
	conn = ic
	log := s.Log.With("via", "ssh", "uid", p.UID, "pid", p.PID, "procs", p.Procs)
	o := &out{w: conn}
	fail := func(msg string, attrs ...any) {
		log.Warn("refused", append([]any{"reason", msg}, attrs...)...)
		_ = o.frame(FrameStderr, []byte("hallpass: "+msg+"\n"))
		_ = o.frame(FrameExit, []byte{1})
	}
	if !s.Permitted(p) {
		fail("this uid may not use hallpass")
		return
	}
	in := bufio.NewReader(conn)
	line, err := in.ReadSlice('\n')
	ic.timeout = lim.idle
	if err != nil {
		fail("malformed request")
		return
	}
	var h Header
	if err := json.Unmarshal(line, &h); err != nil {
		fail("malformed request")
		return
	}
	repo, err := github.ParseRepo(h.Repo)
	if err != nil || (h.Service != "git-upload-pack" && h.Service != "git-receive-pack") {
		fail("hallpass only runs git fetch and push over SSH")
		return
	}
	log = log.With("repo", repo.String(), "op", strings.TrimPrefix(h.Service, "git-"))
	write := h.Service == "git-receive-pack"
	// check returns the allowlist's rule for repo, or why it refuses repo.
	check := func(repo github.Repo) (config.Rule, string) {
		rule, ok := s.Config.Allowed(repo)
		switch {
		case !ok:
			return rule, repo.String() + " isn't in hallpass's allowlist. To allow it: sudo /opt/hallpass/bin/hallpass allow " + repo.String()
		case write && !rule.Write:
			return rule, "agents may only read " + repo.String()
		}
		return rule, ""
	}
	rule, why := check(repo)
	if _, listed := s.Config.Allowed(repo); !listed && !write && s.Config.Anonymous(&repo) {
		s.serveAnonymous(repo, h.GitProtocol, why, in, o, log, fail, lim.idle)
		return
	}
	switch {
	case why != "":
		fail(why)
		return
	case s.Signer == nil:
		fail("this machine has no SSH key. Create one: sudo /opt/hallpass/bin/hallpass ssh-key create")
		return
	}
	if s.CurrentName != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cur, err := s.CurrentName(ctx, repo)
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

	client, _, err := s.dial()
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
	if h.GitProtocol == "version=2" {
		_ = sess.Setenv("GIT_PROTOCOL", "version=2")
	}
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	sess.Stderr = o.writer(FrameStderr)
	if err := sess.Start(fmt.Sprintf("%s '%s/%s.git'", h.Service, repo.Owner, repo.Name)); err != nil {
		fail("GitHub refused the command: " + err.Error())
		return
	}

	if write {
		if !s.relayPush(client, repo, rule, in, stdin, stdout, o, log, p.Procs, lim.checkWait) {
			_ = o.frame(FrameExit, []byte{0})
			return
		}
	} else {
		go func() {
			_, _ = io.Copy(stdin, in)
			stdin.Close()
		}()
		_, _ = io.Copy(o.writer(FrameStdout), stdout)
	}
	code := byte(0)
	if err := sess.Wait(); err != nil {
		if ee, ok := errors.AsType[*ssh.ExitError](err); ok {
			code = byte(ee.ExitStatus()) //nolint:gosec // ssh exit statuses are 0-255
		} else {
			code = 1
		}
	}
	_ = o.frame(FrameExit, []byte{code})
	log.Info("allowed", "exit", code)
}

// serveAnonymous serves a fetch of a repo the allowlist doesn't cover,
// without a credential. why is the allowlist's refusal.
func (s *Server) serveAnonymous(repo github.Repo, gitProtocol, why string, in *bufio.Reader, o *out, log *slog.Logger, fail func(string, ...any), idle time.Duration) {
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
	now, err := s.fetchAnonymous(repo, why, in, o.writer(FrameStdout), idle)
	log = log.With("anonymous", true)
	if now != repo {
		log = log.With("now", now.String())
	}
	if err != nil {
		log.Warn("refused", "reason", err.Error())
		_ = o.frame(FrameStderr, []byte("hallpass: "+err.Error()+"\n"))
		_ = o.frame(FrameExit, []byte{1})
		return
	}
	_ = o.frame(FrameExit, []byte{0})
	log.Info("allowed", "exit", 0)
}

// relayPush runs a receive-pack exchange, checking the push before any of it
// reaches GitHub. It returns false when it refused the push and answered git
// itself.
func (s *Server) relayPush(client *ssh.Client, repo github.Repo, rule config.Rule, in *bufio.Reader, stdin io.WriteCloser, stdout io.Reader, o *out, log *slog.Logger, procs string, checkWait time.Duration) bool {
	// failed answers git when the push can't go on for a reason that isn't
	// a refusal: GitHub or the network failed it.
	failed := func(msg string) bool {
		log.Warn("failed", "reason", msg)
		_ = o.frame(FrameStderr, []byte("hallpass: "+msg+"\n"))
		return false
	}
	up := bufio.NewReader(stdout)
	adv, err := readAdvertisement(up)
	if err != nil {
		return failed("couldn't read GitHub's ref list: " + err.Error())
	}
	_ = o.frame(FrameStdout, noThin(adv))

	// Ask for the default branch while git sends its commands, so the round
	// trip to GitHub overlaps with git's.
	type branch struct {
		name string
		err  error
	}
	defCh := make(chan branch, 1)
	go func() {
		name, err := s.defaultBranch(client, repo)
		defCh <- branch{name, err}
	}()

	push, err := policy.ReadPush(in)
	if err != nil {
		log.Warn("refused", "reason", err.Error())
		_ = o.frame(FrameStderr, []byte("hallpass: "+err.Error()+"\n"))
		return false
	}
	if push.Probe || len(push.Updates) == 0 {
		_, _ = stdin.Write([]byte("0000"))
		stdin.Close()
		_, _ = io.Copy(o.writer(FrameStdout), up)
		return true
	}
	def := <-defCh
	if def.err != nil {
		return failed("couldn't check the default branch: " + def.err.Error())
	}
	shared := make(map[string]bool)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	share := func(u policy.RefUpdate) bool {
		if rule.Ops.Has(op.PushAny) || (rule.Ops.Has(op.PushMine) && s.OwnPR != nil && s.OwnPR(ctx, repo, u.Branch(), u.Old)) {
			shared[u.Ref] = true
			return true
		}
		return false
	}
	check := func(def string) map[string]string {
		return policy.CheckPush(push, policy.Branches{
			Share:     share,
			Default:   def,
			Ops:       rule.Ops,
			Protected: s.Config.ProtectedBranches,
			Tip:       func(b string) string { return s.Ledger.Tip(repo, b) },
			Repo:      repo,
		})
	}
	refused := check(def.name)
	for ref, why := range stale(push, adv) {
		if _, ok := refused[ref]; !ok {
			refused[ref] = why
		}
	}
	if !push.Reports() {
		// GitHub's report is the broker's only record of what a push
		// changed. git always asks for it.
		refused = all(push, "hallpass logs what GitHub does with each ref, and this client didn't ask GitHub to report it. git does, with report-status")
	}
	refuse := func(refused map[string]string) bool {
		log.Warn("refused", "reason", "push", "refs", refused)
		// git reads the answer after it sends the pack, so take the pack
		// first. Nothing of it goes to GitHub. A push of only deletes has
		// no pack, and git waits for the answer with stdin still open.
		if push.HasPack() {
			_, _ = io.Copy(io.Discard, io.LimitReader(in, 1<<30))
		}
		_ = o.frame(FrameStdout, policy.RefusePush(push, refused))
		return false
	}
	if len(refused) > 0 {
		return refuse(refused)
	}

	// GitHub doesn't stop SSH pushes that change workflows, so the broker
	// reads the pack and checks before sending any of it. The pack waits on
	// disk meanwhile.
	var pack *spooled
	if push.HasPack() {
		var err error
		if pack, err = s.Spool.take(in); err != nil {
			return refuse(all(push, err.Error()))
		}
		defer pack.release()
		refused, err := s.checkPack(pack, push, adv, def.name, rule, shared, client, repo, checkWait)
		if err != nil {
			return refuse(all(push, err.Error()))
		}
		if len(refused) > 0 {
			return refuse(refused)
		}
		// The client decides how long its pack takes, and the default
		// branch can change meanwhile, say to a branch this push updates.
		// So ask again, and check against the default as it is now.
		name, err := s.defaultBranch(client, repo)
		if err != nil {
			return refuse(all(push, "hallpass couldn't check the default branch: "+err.Error()))
		}
		if name != def.name {
			def.name = name
			// Only previously inspected exceptions may survive a change of default.
			share = func(u policy.RefUpdate) bool { return shared[u.Ref] }
			if refused := check(name); len(refused) > 0 {
				return refuse(refused)
			}
		}
		if err := pack.rewind(); err != nil {
			return refuse(all(push, "hallpass couldn't read this push back from disk: "+err.Error()))
		}
	}

	// PRs may have closed or moved while the pack was streaming.
	if len(shared) > 0 && !rule.Ops.Has(op.PushAny) {
		recheck, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		for _, u := range push.Updates {
			if shared[u.Ref] && !s.OwnPR(recheck, repo, u.Branch(), u.Old) {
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
	var report bytes.Buffer
	_, _ = io.Copy(io.MultiWriter(&capped{&report, 1 << 20}, &lenient{w: o.writer(FrameStdout)}), up)
	rep := policy.ReportStatus(report.Bytes(), push.SideBand())
	if !rep.Answered {
		log.Warn("failed", "reason", "GitHub's answer to this push didn't arrive, so hallpass can't say which refs it applied")
		return true
	}
	accepted := rep.Accepted
	// Record where each accepted branch now points, so agents can go on
	// from there and from nowhere else. The default branch stays out:
	// push.default governs it, not the ledger.
	for _, ref := range accepted {
		for _, u := range push.Updates {
			if shared[ref] || u.Ref != ref || u.Branch() == "" || strings.EqualFold(u.Branch(), def.name) {
				continue
			}
			tip := u.New
			if u.Delete() {
				tip = ""
			}
			if err := s.Ledger.Record(repo, u.Branch(), tip, procs); err != nil {
				log.Error("ledger write failed; after a restart agents can't update this branch", "branch", u.Branch(), "err", err)
			}
		}
	}
	logReport(log, rep)
	return true
}

// checkPack reads a spooled pack and checks it for changes to workflows and
// protected paths. It waits for a check slot first, since a check can hold
// about 2 GB of commits and trees, half from the pack and half fetched from
// GitHub. The error is the refusal for every ref.
func (s *Server) checkPack(pack io.Reader, push policy.Push, adv []byte, def string, rule config.Rule, shared map[string]bool, client *ssh.Client, repo github.Repo, wait time.Duration) (map[string]string, error) {
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case s.checks <- struct{}{}:
	case <-t.C:
		return nil, errors.New("the broker is checking too many pushes; try again")
	}
	defer func() { <-s.checks }()
	p, err := policy.ReadPack(pack)
	if err != nil {
		return nil, err
	}
	if !rule.Ops.Has(op.PushRewrite) {
		for _, u := range push.Updates {
			if shared[u.Ref] && !u.Delete() && !fastForward(p.Objects, u) {
				return nil, errors.New("cannot prove a fast-forward from the shared branch tip in this pack; rewriting shared branches requires push.rewrite")
			}
		}
	}
	head := refOID(adv, "refs/heads/"+def)
	refused, err := policy.WorkflowChanges(p, push.Updates, head, rule.Paths, func(commits []string) (map[string]policy.Object, error) {
		return fetchTrees(client, repo, commits)
	})
	if err != nil {
		return nil, errors.New("hallpass couldn't check this push for workflow changes: " + err.Error())
	}
	return refused, nil
}

func all(p policy.Push, reason string) map[string]string {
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
func stale(p policy.Push, adv []byte) map[string]string {
	refused := map[string]string{}
	for _, u := range p.Updates {
		at := refOID(adv, u.Ref)
		switch {
		case u.Create() && at != "":
			refused[u.Ref] = "GitHub already has this branch; fetch and push again"
		case !u.Create() && at == "":
			refused[u.Ref] = "GitHub doesn't have this branch; fetch and push again"
		case !u.Create() && at != u.Old:
			refused[u.Ref] = "this push starts from " + u.Old[:7] + ", and GitHub has the branch at " + at[:7] + "; fetch and push again"
		}
	}
	return refused
}

// refOID finds ref's commit in a ref list, or "" when the list doesn't have
// it, as for an empty repo.
func refOID(adv []byte, ref string) string {
	r := bufio.NewReader(bytes.NewReader(adv))
	for {
		line, kind, err := pkt(r)
		if err != nil || kind == flush {
			return ""
		}
		line, _, _ = bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte{0})
		oid, name, ok := bytes.Cut(line, []byte(" "))
		if ok && string(name) == ref && len(oid) == 40 {
			return string(oid)
		}
	}
}

// readAdvertisement reads receive-pack's ref list, up to its flush packet.
func readAdvertisement(r *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		buf.Write(hdr[:])
		var n int
		if _, err := fmt.Sscanf(string(hdr[:]), "%04x", &n); err != nil {
			return nil, errors.New("malformed pkt-line")
		}
		if n == 0 {
			return buf.Bytes(), nil
		}
		if n < 4 || n > 65520 {
			return nil, errors.New("malformed pkt-line")
		}
		if _, err := io.CopyN(&buf, r, int64(n-4)); err != nil {
			return nil, err
		}
	}
}

// defaultBranch reads HEAD's target from upload-pack's ref list, on a second
// session over the same connection. It's "" only for an empty repo.
func (s *Server) defaultBranch(client *ssh.Client, repo github.Repo) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Start(fmt.Sprintf("git-upload-pack '%s/%s.git'", repo.Owner, repo.Name)); err != nil {
		return "", err
	}
	adv, err := readAdvertisement(bufio.NewReader(stdout))
	_, _ = stdin.Write([]byte("0000"))
	stdin.Close()
	if err != nil {
		return "", err
	}
	return headBranch(adv)
}

// headBranch reads the default branch from an upload-pack ref list. A list
// with no HEAD is an empty repo only when it lists no refs either. Anything
// else, like a dangling HEAD, is an error, because "" lets the first push
// through as the new default.
func headBranch(adv []byte) (string, error) {
	_, after, ok := bytes.Cut(adv, []byte("symref=HEAD:refs/heads/"))
	if ok {
		end := bytes.IndexAny(after, " \n\x00")
		if end < 0 {
			end = len(after)
		}
		if end == 0 {
			return "", errors.New("GitHub's ref list names an empty default branch")
		}
		return string(after[:end]), nil
	}
	if bytes.Contains(adv, []byte(" refs/")) {
		return "", errors.New("GitHub's ref list has branches but no default branch")
	}
	return "", nil
}

// Check confirms GitHub accepts the key, and says which address it reached.
// GitHub answers a session with no command by greeting the account the key
// belongs to, and then closing it.
func (s *Server) Check() (login, addr string, err error) {
	client, addr, err := s.dial()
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
func (s *Server) dial() (*ssh.Client, string, error) {
	signer, err := ssh.NewSignerFromSigner(s.Signer)
	if err != nil {
		return nil, "", err
	}
	keys := s.HostKeys
	if keys == nil {
		keys = GitHubHostKeys
	}
	var pinned []ssh.PublicKey
	var algs []string
	for _, k := range keys {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k))
		if err != nil {
			return nil, "", err
		}
		pinned = append(pinned, pk)
		algs = append(algs, pk.Type())
	}
	cfg := &ssh.ClientConfig{
		User:              "git",
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyAlgorithms: algs,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			for _, pk := range pinned {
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
		timeout := fullDial
		if i < len(addrs)-1 {
			timeout = quickDial
		}
		client, answered, err := handshake(addr, timeout, cfg)
		if err != nil {
			if answered {
				return nil, "", err
			}
			failed = append(failed, err.Error())
			continue
		}
		s.reached(addr)
		return client, addr, nil
	}
	return nil, "", errors.New(strings.Join(failed, "; "))
}

// handshake connects to addr and runs the SSH handshake, both within budget,
// then lifts the deadline so a long fetch isn't cut off. answered says the
// address presented a host key before err, so err is its verdict on the host
// key or the broker's key, not a network fault another address might avoid.
func handshake(addr string, budget time.Duration, cfg *ssh.ClientConfig) (client *ssh.Client, answered bool, err error) {
	deadline := time.Now().Add(budget)
	conn, err := (&net.Dialer{Deadline: deadline}).Dial("tcp", addr)
	if err != nil {
		return nil, false, err
	}
	var presented atomic.Bool
	attempt := *cfg
	attempt.HostKeyCallback = func(host string, remote net.Addr, key ssh.PublicKey) error {
		presented.Store(true)
		return cfg.HostKeyCallback(host, remote, key)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		conn.Close()
		return nil, false, err
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, &attempt)
	if err != nil {
		conn.Close()
		if !presented.Load() {
			err = fmt.Errorf("%s: %w", addr, err)
		}
		return nil, presented.Load(), err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		c.Close()
		return nil, true, err
	}
	return ssh.NewClient(c, chans, reqs), true, nil
}

// order lists the addresses to try, the one that worked last first.
func (s *Server) order() []string {
	addrs := s.Addrs
	if addrs == nil {
		addrs = GitHubAddrs
	}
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
	if changed && s.Log != nil {
		s.Log.Info("reaching GitHub over SSH", "addr", addr)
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

type capped struct {
	buf *bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}
