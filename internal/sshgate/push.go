package sshgate

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/gitpolicy"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/op"
	"github.com/mbriggs/hallpass/internal/wire"
)

type pushOutcome uint8

const (
	pushForwarded pushOutcome = iota
	pushRefused
	pushFailed
)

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
		o.say(msg)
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
		o.say(err.Error())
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
		for ref, why := range refused {
			refused[ref] = s.cfg.Advise(why)
		}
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
		o.say(msg)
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
	// A temporary grant can end while the pack streams.
	if now, _ := s.cfg.Allowed(repo); rule.Ops&^now.Ops&op.Pushes() != 0 {
		return refuse(all(push, "a temporary grant ended while hallpass was checking this push; push again"))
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
