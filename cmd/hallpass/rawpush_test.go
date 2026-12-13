package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/peer"
	"github.com/mbriggs/hallpass/internal/sshgate"
	"github.com/mbriggs/hallpass/internal/wire"
)

// rawRig is a gate in front of a fake GitHub, for pushes git itself
// wouldn't send: a hostile client writes the wrapper's protocol by hand.
type rawRig struct {
	t        *testing.T
	bare     string
	seed     string
	sock     string
	gate     *sshgate.Server
	ledger   *sshgate.Ledger
	log      *syncBuffer
	plain    []string
	lastExit int
}

const zeroOID = "0000000000000000000000000000000000000000"

var widgets = gitref.Repo{Owner: "acme", Name: "widgets"}

func newRawRig(t *testing.T) *rawRig {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	tmp, err := os.MkdirTemp("/tmp", "hpraw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	r := &rawRig{t: t, log: new(syncBuffer)}
	r.plain = []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x"}
	root := filepath.Join(tmp, "gh")
	r.bare = filepath.Join(root, "acme", "widgets.git")
	r.seed = filepath.Join(tmp, "seed")
	r.git(tmp, "init", "-q", "--bare", "-b", "main", r.bare)
	r.git(tmp, "init", "-q", "-b", "main", r.seed)
	r.git(r.seed, "commit", "-q", "--allow-empty", "-m", "seed")
	r.git(r.seed, "push", "-q", r.bare, "main", "main:colleague")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := ssh.NewPublicKey(&key.PublicKey)
	addr, hostKey := fakeGitHubSSH(t, root, pub, func(string, []string) io.Writer { return nil })
	r.sock = filepath.Join(tmp, "ssh.sock")
	ln, err := net.Listen("unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	spool, err := sshgate.OpenSpool(filepath.Join(tmp, "spool"), sshgate.MaxSpool)
	if err != nil {
		t.Fatal(err)
	}
	r.ledger = sshgate.OpenLedger("")
	r.gate, err = sshgate.NewServer(sshgate.Options{
		Config: &config.Config{
			SSH:               &config.Key{},
			Repos:             []config.Repo{{Match: "acme/widgets"}},
			ProtectedBranches: []string{"main", "release/*"},
		},
		Signer:    key,
		Ledger:    r.ledger,
		Spool:     spool,
		Log:       slog.New(slog.NewJSONHandler(r.log, nil)),
		Permitted: func(p peer.Peer) bool { return p.Known && p.UID == uint32(os.Getuid()) },
		Addrs:     []string{addr},
		HostKeys:  []string{hostKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = r.gate.Serve(ln) }()
	return r
}

func (r *rawRig) git(dir string, args ...string) string {
	r.t.Helper()
	out, err := r.gitTry(dir, args...)
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return out
}

func (r *rawRig) gitTry(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), r.plain...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// commit makes a commit in seed that GitHub doesn't have, and returns its
// ID and a pack that holds it.
func (r *rawRig) commit(msg string) (oid string, pack []byte) {
	r.t.Helper()
	r.git(r.seed, "commit", "-q", "--allow-empty", "-m", msg)
	oid = r.git(r.seed, "rev-parse", "HEAD")
	cmd := exec.Command("git", "pack-objects", "--stdout", "--revs", "-q")
	cmd.Dir, cmd.Env = r.seed, append(os.Environ(), r.plain...)
	cmd.Stdin = strings.NewReader(oid + "\n")
	pack, err := cmd.Output()
	if err != nil {
		r.t.Fatal(err)
	}
	return oid, pack
}

func pktLine(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// push sends one receive-pack command and a pack, as a client that writes
// the protocol by hand would, and returns what the gate answered.
func (r *rawRig) push(command string, pack []byte) (stdout, stderr string) {
	r.t.Helper()
	return r.send(command, pack, false)
}

// send is push, and with hangUp it closes the connection once the push is
// sent, without waiting for the answer.
func (r *rawRig) send(command string, pack []byte, hangUp bool) (stdout, stderr string) {
	r.t.Helper()
	c, err := net.Dial("unix", r.sock)
	if err != nil {
		r.t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	hdr, _ := json.Marshal(wire.SSHHeader{Service: "git-receive-pack", Repo: "acme/widgets"})
	if _, err := c.Write(append(hdr, '\n')); err != nil {
		r.t.Fatal(err)
	}
	var so, se bytes.Buffer
	r.lastExit = -1
	read := func() bool {
		kind, data, err := wire.ReadFrame(c)
		if err != nil {
			return false
		}
		switch kind {
		case wire.FrameStdout:
			so.Write(data)
		case wire.FrameStderr:
			se.Write(data)
		case wire.FrameExit:
			if len(data) > 0 {
				r.lastExit = int(data[0])
			}
			return false
		}
		return true
	}
	// GitHub's ref list comes first, and ends in a flush packet.
	for !bytes.HasSuffix(so.Bytes(), []byte("0000")) {
		if !read() {
			r.t.Fatalf("no ref list: %s", se.String())
		}
	}
	so.Reset()
	body := append([]byte(pktLine(command+"\n")+"0000"), pack...)
	if _, err := c.Write(body); err != nil {
		r.t.Fatal(err)
	}
	if hangUp {
		return "", ""
	}
	_ = c.(*net.UnixConn).CloseWrite()
	for read() {
	}
	return so.String(), se.String()
}

// The ledger passes a delete whose old commit is the one agents last
// pushed. receive-pack doesn't compare a delete's old commit once the repo
// no longer has that commit, so the gate compares it with GitHub's ref
// list itself.
func TestDeleteMustStartFromGitHubsCommit(t *testing.T) {
	t.Parallel()
	r := newRawRig(t)
	oid, pack := r.commit("the agent's")
	if out, _ := r.push(zeroOID+" "+oid+" refs/heads/agent/b\x00report-status", pack); !strings.Contains(out, "ok refs/heads/agent/b") {
		t.Fatalf("setup push: %q", out)
	}
	if tip := r.ledger.Tip(widgets, "agent/b"); tip.String() != oid {
		t.Fatalf("ledger has %s, want %s", tip, oid)
	}
	// The user takes the branch over with their own history, and the
	// agent's commit, now unreachable, is pruned.
	user := r.git(r.bare, "rev-parse", "refs/heads/colleague")
	r.git(r.bare, "update-ref", "refs/heads/agent/b", user)
	r.git(r.bare, "reflog", "expire", "--expire=now", "--all")
	r.git(r.bare, "gc", "-q", "--prune=now")
	if _, err := r.gitTry(r.bare, "cat-file", "-e", oid); err == nil {
		t.Fatal("setup: GitHub still has the agent's commit")
	}

	out, _ := r.push(oid+" "+zeroOID+" refs/heads/agent/b\x00report-status", nil)
	if want := "ng refs/heads/agent/b hallpass: this push starts from " + oid[:7] + ", and GitHub has the branch at " + user[:7]; !strings.Contains(out, want) {
		t.Errorf("answer %q, want %q", out, want)
	}
	if got := r.git(r.bare, "rev-parse", "refs/heads/agent/b"); got != user {
		t.Errorf("the user's branch is at %q, want %s", got, user)
	}

	// An update from the stale commit is refused the same way, and so is a
	// create over a branch GitHub has.
	next, pack := r.commit("the agent's next")
	if out, _ := r.push(oid+" "+next+" refs/heads/agent/b\x00report-status", pack); !strings.Contains(out, "ng refs/heads/agent/b hallpass: this push starts from") {
		t.Errorf("stale update: %q", out)
	}
	if out, _ := r.push(zeroOID+" "+next+" refs/heads/agent/b\x00report-status", pack); !strings.Contains(out, "ng refs/heads/agent/b hallpass: GitHub already has this branch") {
		t.Errorf("create over a branch: %q", out)
	}
	if got := r.git(r.bare, "rev-parse", "refs/heads/agent/b"); got != user {
		t.Errorf("the user's branch is at %q, want %s", got, user)
	}
}

// waitLog waits for the broker to log a line that holds want, and returns
// the log.
func (r *rawRig) waitLog(want string) string {
	r.t.Helper()
	for range 500 {
		if l := string(r.log.Bytes()); strings.Contains(l, want) {
			return l
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.t.Fatalf("no %q in the log:\n%s", want, r.log.Bytes())
	return ""
}

// GitHub's report is the broker's only record of what a push changed: the
// log's refs and the ledger both come from it. A client that doesn't ask
// for the report would get a push applied that neither holds, so it's
// refused before anything reaches GitHub.
func TestPushMustAskForGitHubsReport(t *testing.T) {
	t.Parallel()
	r := newRawRig(t)
	oid, pack := r.commit("quiet")
	out, stderr := r.push(zeroOID+" "+oid+" refs/heads/agent/quiet\x00", pack)
	if !strings.Contains(out, "ng refs/heads/agent/quiet hallpass: hallpass logs what GitHub does with each ref") {
		t.Errorf("answer %q", out)
	}
	if !strings.Contains(stderr, "hallpass logs what GitHub does with each ref") {
		t.Errorf("stderr %q, want refusal message for client that omitted report-status", stderr)
	}
	if r.lastExit != 1 {
		t.Errorf("exit code = %d, want 1", r.lastExit)
	}
	if got, err := r.gitTry(r.bare, "rev-parse", "--verify", "-q", "refs/heads/agent/quiet"); err == nil {
		t.Errorf("GitHub has agent/quiet at %s", got)
	}
	if l := r.waitLog(`"msg":"refused"`); strings.Contains(l, `"msg":"forwarded"`) {
		t.Errorf("the push was forwarded:\n%s", l)
	}
}

// A client that hangs up once its push is sent doesn't stop GitHub from
// applying it. The broker reads GitHub's answer all the same, so the log
// and the ledger hold what landed.
func TestPushIsRecordedWhenTheClientHangsUp(t *testing.T) {
	t.Parallel()
	r := newRawRig(t)
	oid, pack := r.commit("hang up")
	r.send(zeroOID+" "+oid+" refs/heads/agent/gone\x00report-status", pack, true)
	l := r.waitLog(`"msg":"pushed"`)
	if want := `"msg":"forwarded"`; !strings.Contains(l, want) || !strings.Contains(l, `"sent":["refs/heads/agent/gone:`+zeroOID+`..`+oid+`"]`) {
		t.Errorf("the log doesn't say what was sent:\n%s", l)
	}
	if !strings.Contains(l, `"msg":"pushed"`) || !strings.Contains(l, `"refs":["refs/heads/agent/gone"]`) {
		t.Errorf("the log doesn't say what GitHub accepted:\n%s", l)
	}
	if got := r.git(r.bare, "rev-parse", "refs/heads/agent/gone"); got != oid {
		t.Fatalf("GitHub has agent/gone at %q, want %s", got, oid)
	}
	if tip := r.ledger.Tip(widgets, "agent/gone"); tip.String() != oid {
		t.Errorf("the ledger has %s for agent/gone, want %s", tip, oid)
	}
}

// A malformed push command section has no report-status answer, so the gate
// must return a non-zero exit frame rather than exit 0.
func TestMalformedPushExitsNonZero(t *testing.T) {
	t.Parallel()
	r := newRawRig(t)
	c, err := net.Dial("unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	hdr, _ := json.Marshal(wire.SSHHeader{Service: "git-receive-pack", Repo: "acme/widgets"})
	if _, err := c.Write(append(hdr, '\n')); err != nil {
		t.Fatal(err)
	}
	var so bytes.Buffer
	for !bytes.HasSuffix(so.Bytes(), []byte("0000")) {
		kind, data, err := wire.ReadFrame(c)
		if err != nil {
			t.Fatal(err)
		}
		if kind == wire.FrameStdout {
			so.Write(data)
		}
	}
	if _, err := c.Write([]byte("zzzz")); err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.UnixConn).CloseWrite()
	var stderr bytes.Buffer
	var gotExit bool
	var exitCode byte
	for {
		kind, data, err := wire.ReadFrame(c)
		if err != nil {
			break
		}
		switch kind {
		case wire.FrameStderr:
			stderr.Write(data)
		case wire.FrameExit:
			gotExit = true
			if len(data) > 0 {
				exitCode = data[0]
			}
		}
	}
	if !gotExit || exitCode == 0 {
		t.Fatalf("malformed push got exit=(%v, %d), stderr=%q; want non-zero exit", gotExit, exitCode, stderr.String())
	}
}

// If the default branch switches while a push pack is streaming to a branch
// with different workflows, the broker must re-run the workflow check against
// the new default branch's head rather than trusting the stale default.
func TestDefaultBranchSwitchRechecksWorkflows(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	tmp, err := os.MkdirTemp("/tmp", "hptoctou")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	plain := []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x"}
	git := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), plain...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	root := filepath.Join(tmp, "gh")
	bare := filepath.Join(root, "acme", "widgets.git")
	seed := filepath.Join(tmp, "seed")
	git(tmp, "init", "-q", "--bare", "-b", "main", bare)
	git(bare, "config", "uploadpack.allowFilter", "true")
	git(bare, "config", "uploadpack.allowAnySHA1InWant", "true")
	git(tmp, "init", "-q", "-b", "main", seed)
	os.MkdirAll(filepath.Join(seed, ".github", "workflows"), 0o755)
	os.WriteFile(filepath.Join(seed, ".github", "workflows", "ci.yml"), []byte("on: push # v1\n"), 0o644)
	git(seed, "add", "-A")
	git(seed, "commit", "-q", "-m", "v1 workflow on main")
	mainOID := git(seed, "rev-parse", "HEAD")
	git(seed, "push", "-q", bare, "main")

	// Branch "hardened" has a different workflow; it will become the default mid-push.
	git(seed, "checkout", "-q", "-b", "hardened")
	os.WriteFile(filepath.Join(seed, ".github", "workflows", "ci.yml"), []byte("on: push # v2 hardened\n"), 0o644)
	git(seed, "add", "-A")
	git(seed, "commit", "-q", "-m", "v2 workflow on hardened")
	git(seed, "push", "-q", bare, "hardened")

	// Agent prepares a new branch from main (carrying v1 workflow).
	git(seed, "checkout", "-q", "main")
	os.WriteFile(filepath.Join(seed, "app.txt"), []byte("change\n"), 0o644)
	git(seed, "add", "app.txt")
	git(seed, "commit", "-q", "-m", "agent branch with v1 workflow")
	oid := git(seed, "rev-parse", "HEAD")
	packCmd := exec.Command("git", "pack-objects", "--stdout", "--revs", "-q")
	packCmd.Dir, packCmd.Env = seed, append(os.Environ(), plain...)
	packCmd.Stdin = strings.NewReader(oid + "\n^" + mainOID + "\n")
	pack, err := packCmd.Output()
	if err != nil {
		t.Fatal(err)
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := ssh.NewPublicKey(&key.PublicKey)
	var flipped atomic.Bool
	addr, hostKey := fakeGitHubSSH(t, root, pub, func(svc string, env []string) io.Writer {
		// Flip default branch to "hardened" during the broker's blobless fetch.
		if svc == "git-upload-pack" && slices.Contains(env, "GIT_PROTOCOL=version=2") && flipped.CompareAndSwap(false, true) {
			if out, err := exec.Command("git", "-C", bare, "symbolic-ref", "HEAD", "refs/heads/hardened").CombinedOutput(); err != nil {
				t.Errorf("symbolic-ref: %s", out)
			}
		}
		return nil
	})
	sock := filepath.Join(tmp, "ssh.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	spool, err := sshgate.OpenSpool(filepath.Join(tmp, "spool"), sshgate.MaxSpool)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := sshgate.NewServer(sshgate.Options{
		Config: &config.Config{
			SSH:               &config.Key{},
			Repos:             []config.Repo{{Match: "acme/widgets"}},
			ProtectedBranches: []string{"main", "release/*"},
		},
		Signer:    key,
		Ledger:    sshgate.OpenLedger(""),
		Spool:     spool,
		Log:       slog.New(slog.DiscardHandler),
		Permitted: func(p peer.Peer) bool { return p.Known && p.UID == uint32(os.Getuid()) },
		Addrs:     []string{addr},
		HostKeys:  []string{hostKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gate.Serve(ln) }()

	rig := &rawRig{t: t, bare: bare, seed: seed, sock: sock, gate: gate, plain: plain}
	out, _ := rig.push(zeroOID+" "+oid+" refs/heads/agent/sneaky\x00report-status", pack)
	if !flipped.Load() {
		t.Fatal("setup: HEAD never flipped during blobless fetch")
	}
	if !strings.Contains(out, ".github/workflows") {
		t.Errorf("push with stale default workflow was not refused: %q", out)
	}
	if got, err := rig.gitTry(bare, "rev-parse", "--verify", "-q", "refs/heads/agent/sneaky"); err == nil {
		t.Errorf("agent/sneaky landed on GitHub at %s despite default branch switching to hardened", got)
	}
}

// A healthy client uploading a pack more slowly than the idle timeout (keeping
// the client socket alive with continuous traffic) must not lose the upstream
// SSH connection while the broker is spooling the pack to disk.
func TestSlowSpoolUploadSurvivesShortUpstreamIdle(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	tmp, err := os.MkdirTemp("/tmp", "hpslow")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	plain := []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x"}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), plain...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	root := filepath.Join(tmp, "gh")
	bare := filepath.Join(root, "acme", "widgets.git")
	seed := filepath.Join(tmp, "seed")
	runGit(tmp, "init", "-q", "--bare", "-b", "main", bare)
	runGit(bare, "config", "uploadpack.allowFilter", "true")
	runGit(tmp, "init", "-q", "-b", "main", seed)
	runGit(seed, "commit", "-q", "--allow-empty", "-m", "seed")
	runGit(seed, "push", "-q", bare, "main")
	mainOID := runGit(seed, "rev-parse", "HEAD")
	runGit(seed, "commit", "-q", "--allow-empty", "-m", "slow upload")
	oid := runGit(seed, "rev-parse", "HEAD")
	packCmd := exec.Command("git", "pack-objects", "--stdout", "--revs", "-q")
	packCmd.Dir, packCmd.Env = seed, append(os.Environ(), plain...)
	packCmd.Stdin = strings.NewReader(oid + "\n^" + mainOID + "\n")
	pack, err := packCmd.Output()
	if err != nil {
		t.Fatal(err)
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := ssh.NewPublicKey(&key.PublicKey)
	addr, hostKey := fakeGitHubSSH(t, root, pub, func(string, []string) io.Writer { return nil })
	sock := filepath.Join(tmp, "ssh.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	spool, err := sshgate.OpenSpool(filepath.Join(tmp, "spool"), sshgate.MaxSpool)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := sshgate.NewServer(sshgate.Options{
		Config: &config.Config{
			SSH:               &config.Key{},
			Repos:             []config.Repo{{Match: "acme/widgets"}},
			ProtectedBranches: []string{"main"},
		},
		Signer:    key,
		Ledger:    sshgate.OpenLedger(""),
		Spool:     spool,
		Log:       slog.New(slog.DiscardHandler),
		Permitted: func(p peer.Peer) bool { return p.Known && p.UID == uint32(os.Getuid()) },
		Addrs:     []string{addr},
		HostKeys:  []string{hostKey},
		Limits:    sshgate.Limits{Idle: 250 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gate.Serve(ln) }()

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	hdr, _ := json.Marshal(wire.SSHHeader{Service: "git-receive-pack", Repo: "acme/widgets"})
	if _, err := c.Write(append(hdr, '\n')); err != nil {
		t.Fatal(err)
	}
	var so, se bytes.Buffer
	read := func() bool {
		kind, data, err := wire.ReadFrame(c)
		if err != nil {
			return false
		}
		switch kind {
		case wire.FrameStdout:
			so.Write(data)
		case wire.FrameStderr:
			se.Write(data)
		case wire.FrameExit:
			return false
		}
		return true
	}
	for !bytes.HasSuffix(so.Bytes(), []byte("0000")) {
		if !read() {
			t.Fatalf("no ref list: stdout=%q stderr=%q", so.String(), se.String())
		}
	}
	so.Reset()
	if _, err := io.WriteString(c, pktLine(zeroOID+" "+oid+" refs/heads/agent/slow\x00report-status\n")+"0000"); err != nil {
		t.Fatal(err)
	}
	// Trickle the pack over ~600ms (> 2x the 250ms idle budget) so the client
	// socket stays active while the upstream SSH socket sits idle during spooling.
	chunks := 12
	step := max(len(pack)/chunks, 1)
	for off := 0; off < len(pack); off += step {
		end := min(off+step, len(pack))
		if _, err := c.Write(pack[off:end]); err != nil {
			t.Fatalf("write pack chunk: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = c.(*net.UnixConn).CloseWrite()
	for read() {
	}
	if !strings.Contains(so.String(), "ok refs/heads/agent/slow") {
		t.Fatalf("slow upload failed: stdout=%q stderr=%q", so.String(), se.String())
	}
	if got := runGit(bare, "rev-parse", "refs/heads/agent/slow"); got != oid {
		t.Errorf("agent/slow = %q, want %s", got, oid)
	}
}

// If main advances during the first workflow check (triggering a second
// WorkflowChanges fetch) and the pushed agent branch becomes the default branch
// during that second fetch, the broker must reconfirm the default branch and
// refuse the push without push.default.
func TestSecondFetchDefaultBranchSwitchRefused(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	tmp, err := os.MkdirTemp("/tmp", "hprace2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	plain := []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x"}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), plain...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	root := filepath.Join(tmp, "gh")
	bare := filepath.Join(root, "acme", "widgets.git")
	seed := filepath.Join(tmp, "seed")
	runGit(tmp, "init", "-q", "--bare", "-b", "main", bare)
	runGit(bare, "config", "uploadpack.allowFilter", "true")
	runGit(bare, "config", "uploadpack.allowAnySHA1InWant", "true")
	runGit(tmp, "init", "-q", "-b", "main", seed)
	os.MkdirAll(filepath.Join(seed, ".github", "workflows"), 0o755)
	os.WriteFile(filepath.Join(seed, ".github", "workflows", "ci.yml"), []byte("on: push\n"), 0o644)
	runGit(seed, "add", "-A")
	runGit(seed, "commit", "-q", "-m", "main v1")
	runGit(seed, "push", "-q", bare, "main")

	// Agent owns branch "topic" at t1.
	runGit(seed, "checkout", "-q", "-b", "topic")
	os.WriteFile(filepath.Join(seed, "topic.txt"), []byte("v1\n"), 0o644)
	runGit(seed, "add", "topic.txt")
	runGit(seed, "commit", "-q", "-m", "topic v1")
	t1 := runGit(seed, "rev-parse", "HEAD")
	runGit(seed, "push", "-q", bare, "topic")

	// Prepare main v2 (no workflow change) and push it to a staging ref so bare has the object.
	runGit(seed, "checkout", "-q", "main")
	os.WriteFile(filepath.Join(seed, "readme.txt"), []byte("v2\n"), 0o644)
	runGit(seed, "add", "readme.txt")
	runGit(seed, "commit", "-q", "-m", "main v2")
	m2 := runGit(seed, "rev-parse", "HEAD")
	runGit(seed, "push", "-q", bare, "HEAD:refs/heads/staging-main-v2")

	// Prepare agent update t1 -> t2 on topic (no workflow change).
	runGit(seed, "checkout", "-q", "topic")
	os.WriteFile(filepath.Join(seed, "topic.txt"), []byte("v2\n"), 0o644)
	runGit(seed, "add", "topic.txt")
	runGit(seed, "commit", "-q", "-m", "topic v2")
	t2 := runGit(seed, "rev-parse", "HEAD")
	packCmd := exec.Command("git", "pack-objects", "--stdout", "--revs", "-q")
	packCmd.Dir, packCmd.Env = seed, append(os.Environ(), plain...)
	packCmd.Stdin = strings.NewReader(t2 + "\n^" + t1 + "\n")
	pack, err := packCmd.Output()
	if err != nil {
		t.Fatal(err)
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := ssh.NewPublicKey(&key.PublicKey)
	var fetches atomic.Int32
	addr, hostKey := fakeGitHubSSH(t, root, pub, func(svc string, env []string) io.Writer {
		if svc == "git-upload-pack" && slices.Contains(env, "GIT_PROTOCOL=version=2") {
			switch fetches.Add(1) {
			case 1:
				// First fetch: advance main so checkAndConfirmPack triggers a second fetch.
				if out, err := exec.Command("git", "-C", bare, "update-ref", "refs/heads/main", m2).CombinedOutput(); err != nil {
					t.Errorf("update-ref: %s", out)
				}
			case 2:
				// Second fetch: make topic the default branch before forwarding.
				if out, err := exec.Command("git", "-C", bare, "symbolic-ref", "HEAD", "refs/heads/topic").CombinedOutput(); err != nil {
					t.Errorf("symbolic-ref: %s", out)
				}
			}
		}
		return nil
	})
	sock := filepath.Join(tmp, "ssh.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	spool, err := sshgate.OpenSpool(filepath.Join(tmp, "spool"), sshgate.MaxSpool)
	if err != nil {
		t.Fatal(err)
	}
	ledger := sshgate.OpenLedger("")
	t1OID, _ := gitref.ParseOID(t1)
	if err := ledger.Record(widgets, "topic", t1OID, "test"); err != nil {
		t.Fatal(err)
	}
	gate, err := sshgate.NewServer(sshgate.Options{
		Config: &config.Config{
			SSH:               &config.Key{},
			Repos:             []config.Repo{{Match: "acme/widgets"}},
			ProtectedBranches: []string{"main"},
		},
		Signer:    key,
		Ledger:    ledger,
		Spool:     spool,
		Log:       slog.New(slog.DiscardHandler),
		Permitted: func(p peer.Peer) bool { return p.Known && p.UID == uint32(os.Getuid()) },
		Addrs:     []string{addr},
		HostKeys:  []string{hostKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gate.Serve(ln) }()

	rig := &rawRig{t: t, bare: bare, seed: seed, sock: sock, gate: gate, plain: plain}
	out, _ := rig.push(t1+" "+t2+" refs/heads/topic\x00report-status", pack)
	if got := fetches.Load(); got < 2 {
		t.Fatalf("setup: saw %d blobless fetches, want >= 2", got)
	}
	if !strings.Contains(out, "default branch") {
		t.Errorf("push to branch made default during second fetch was not refused: %q", out)
	}
	if got := runGit(bare, "rev-parse", "refs/heads/topic"); got != t1 {
		t.Errorf("refs/heads/topic moved to %s, want %s", got, t1)
	}
}

// When a push to the default branch passes initially under push.default and the
// default switches away mid-push, push.any must not retroactively grant shared
// status after FastForward checks have already run.
func TestDefaultSwitchAwayDoesNotGrantNewShare(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	tmp, err := os.MkdirTemp("/tmp", "hpshare")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	plain := []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x"}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), plain...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	root := filepath.Join(tmp, "gh")
	bare := filepath.Join(root, "acme", "widgets.git")
	seed := filepath.Join(tmp, "seed")
	runGit(tmp, "init", "-q", "--bare", "-b", "main", bare)
	runGit(bare, "config", "uploadpack.allowFilter", "true")
	runGit(bare, "config", "uploadpack.allowAnySHA1InWant", "true")
	runGit(tmp, "init", "-q", "-b", "main", seed)
	os.WriteFile(filepath.Join(seed, "a.txt"), []byte("1\n"), 0o644)
	runGit(seed, "add", "a.txt")
	runGit(seed, "commit", "-q", "-m", "main v1")
	m1 := runGit(seed, "rev-parse", "HEAD")
	runGit(seed, "push", "-q", bare, "main")

	// Branch "other" will become default mid-push.
	runGit(seed, "checkout", "-q", "-b", "other")
	os.WriteFile(filepath.Join(seed, "b.txt"), []byte("2\n"), 0o644)
	runGit(seed, "add", "b.txt")
	runGit(seed, "commit", "-q", "-m", "other")
	runGit(seed, "push", "-q", bare, "other")

	// Build an orphan commit (non-fast-forward relative to m1) to push to main.
	runGit(seed, "checkout", "-q", "--orphan", "rewrite")
	runGit(seed, "rm", "-rf", "-q", ".")
	os.WriteFile(filepath.Join(seed, "c.txt"), []byte("3\n"), 0o644)
	runGit(seed, "add", "c.txt")
	runGit(seed, "commit", "-q", "-m", "rewrite main")
	m2 := runGit(seed, "rev-parse", "HEAD")
	packCmd := exec.Command("git", "pack-objects", "--stdout", "--revs", "-q")
	packCmd.Dir, packCmd.Env = seed, append(os.Environ(), plain...)
	packCmd.Stdin = strings.NewReader(m2 + "\n")
	pack, err := packCmd.Output()
	if err != nil {
		t.Fatal(err)
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := ssh.NewPublicKey(&key.PublicKey)
	var flipped atomic.Bool
	addr, hostKey := fakeGitHubSSH(t, root, pub, func(svc string, env []string) io.Writer {
		if svc == "git-upload-pack" && slices.Contains(env, "GIT_PROTOCOL=version=2") && flipped.CompareAndSwap(false, true) {
			if out, err := exec.Command("git", "-C", bare, "symbolic-ref", "HEAD", "refs/heads/other").CombinedOutput(); err != nil {
				t.Errorf("symbolic-ref: %s", out)
			}
		}
		return nil
	})
	sock := filepath.Join(tmp, "ssh.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	spool, err := sshgate.OpenSpool(filepath.Join(tmp, "spool"), sshgate.MaxSpool)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := sshgate.NewServer(sshgate.Options{
		Config: &config.Config{
			SSH: &config.Key{},
			Repos: []config.Repo{{
				Match: "acme/widgets",
				Allow: []config.Grant{"push.default", "push.any"},
			}},
		},
		Signer:    key,
		Ledger:    sshgate.OpenLedger(""),
		Spool:     spool,
		Log:       slog.New(slog.DiscardHandler),
		Permitted: func(p peer.Peer) bool { return p.Known && p.UID == uint32(os.Getuid()) },
		Addrs:     []string{addr},
		HostKeys:  []string{hostKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gate.Serve(ln) }()

	rig := &rawRig{t: t, bare: bare, seed: seed, sock: sock, gate: gate, plain: plain}
	out, _ := rig.push(m1+" "+m2+" refs/heads/main\x00report-status", pack)
	if !flipped.Load() {
		t.Fatal("setup: HEAD never flipped")
	}
	if !strings.Contains(out, "agents can only update branches they created") {
		t.Errorf("former default branch was not refused on recheck: %q", out)
	}
	if got := runGit(bare, "rev-parse", "refs/heads/main"); got != m1 {
		t.Errorf("refs/heads/main moved to %s, want %s", got, m1)
	}
}

// A client that stalls silently mid-pack must time out once after Idle, exit
// non-zero, and log "failed" rather than draining the socket for a second Idle
// period and logging a policy refusal.
func TestStalledPackUploadFailsOnceWithoutRearmingIdle(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	tmp, err := os.MkdirTemp("/tmp", "hpstall")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	plain := []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@x", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@x"}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), plain...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	root := filepath.Join(tmp, "gh")
	bare := filepath.Join(root, "acme", "widgets.git")
	seed := filepath.Join(tmp, "seed")
	runGit(tmp, "init", "-q", "--bare", "-b", "main", bare)
	runGit(tmp, "init", "-q", "-b", "main", seed)
	runGit(seed, "commit", "-q", "--allow-empty", "-m", "seed")
	runGit(seed, "push", "-q", bare, "main")
	oid := runGit(seed, "rev-parse", "HEAD")

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _ := ssh.NewPublicKey(&key.PublicKey)
	addr, hostKey := fakeGitHubSSH(t, root, pub, func(string, []string) io.Writer { return nil })
	sock := filepath.Join(tmp, "ssh.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	spool, err := sshgate.OpenSpool(filepath.Join(tmp, "spool"), sshgate.MaxSpool)
	if err != nil {
		t.Fatal(err)
	}
	var logBuf syncBuffer
	const idle = 250 * time.Millisecond
	gate, err := sshgate.NewServer(sshgate.Options{
		Config: &config.Config{
			SSH:               &config.Key{},
			Repos:             []config.Repo{{Match: "acme/widgets"}},
			ProtectedBranches: []string{"main"},
		},
		Signer:    key,
		Ledger:    sshgate.OpenLedger(""),
		Spool:     spool,
		Log:       slog.New(slog.NewJSONHandler(&logBuf, nil)),
		Permitted: func(p peer.Peer) bool { return p.Known && p.UID == uint32(os.Getuid()) },
		Addrs:     []string{addr},
		HostKeys:  []string{hostKey},
		Limits:    sshgate.Limits{Idle: idle},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gate.Serve(ln) }()

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	hdr, _ := json.Marshal(wire.SSHHeader{Service: "git-receive-pack", Repo: "acme/widgets"})
	if _, err := c.Write(append(hdr, '\n')); err != nil {
		t.Fatal(err)
	}
	var so, se bytes.Buffer
	exitCode := -1
	read := func() bool {
		kind, data, err := wire.ReadFrame(c)
		if err != nil {
			return false
		}
		switch kind {
		case wire.FrameStdout:
			so.Write(data)
		case wire.FrameStderr:
			se.Write(data)
		case wire.FrameExit:
			if len(data) > 0 {
				exitCode = int(data[0])
			}
			return false
		}
		return true
	}
	for !bytes.HasSuffix(so.Bytes(), []byte("0000")) {
		if !read() {
			t.Fatalf("no ref list: stderr=%q", se.String())
		}
	}
	so.Reset()
	start := time.Now()
	// Send valid push command + partial pack header, then stay silent without closing.
	if _, err := io.WriteString(c, pktLine(zeroOID+" "+oid+" refs/heads/agent/stalled\x00report-status\n")+"0000PACK"); err != nil {
		t.Fatal(err)
	}
	for read() {
	}
	elapsed := time.Since(start)
	if elapsed >= 2*idle-50*time.Millisecond {
		t.Errorf("stalled upload took %v (>= ~2x Idle %v), idleConn was re-armed", elapsed, idle)
	}
	if exitCode != 1 {
		t.Errorf("exit code = %d, want 1 (stderr=%q)", exitCode, se.String())
	}
	logged := string(logBuf.Bytes())
	if !strings.Contains(logged, `"msg":"failed"`) || strings.Contains(logged, `"msg":"refused"`) {
		t.Errorf("unexpected log for stalled upload:\n%s", logged)
	}
}
