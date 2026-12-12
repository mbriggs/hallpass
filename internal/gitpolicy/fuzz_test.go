package gitpolicy

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"io"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/mbriggs/hallpass/internal/gitref"
)

// The workflow check is the only guard against agents changing
// .github/workflows over git, so these targets check what it relies on,
// not just that it doesn't crash. Run them with make fuzz.

// withTrailer appends the SHA-1 trailer a pack ends with, so mutated bodies
// get past the checksum and the fuzzer reaches the entries and deltas.
func withTrailer(body []byte) []byte {
	sum := sha1.Sum(body)
	return append(bytes.Clone(body), sum[:]...)
}

// fuzzRepo builds a repo whose history has deltas of both kinds and a
// workflow edit. It returns the repo, the base commit, a commit that changes
// only code, and one that changes a workflow.
func fuzzRepo(tb testing.TB) (r repo, base, code, evil gitref.OID) {
	tb.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		tb.Skip("no git")
	}
	r = repo{tb, tb.TempDir()}
	r.git("", "init", "-q", "-b", "main")
	// A large file edited twice gives pack-objects something to delta.
	big := strings.Repeat("line of code\n", 400)
	r.write("src/main.go", big)
	r.write(".github/workflows/ci.yml", "on: push\njobs: {test: {}}\n")
	base = r.commit("base")
	r.write("src/main.go", big+"more\n")
	code = r.commit("code")
	r.write(".github/workflows/ci.yml", "on: push\njobs: {test: {}, steal: {}}\n")
	r.write("src/main.go", big+"more\neven more\n")
	evil = r.commit("workflow edit")
	return r, base, code, evil
}

// seedPacks are real packs of the pushes, without their trailers, with
// offset deltas and with ref deltas.
func seedPacks(r repo, tip, base gitref.OID) [][]byte {
	var out [][]byte
	for _, flags := range [][]string{{"--delta-base-offset"}, {}} {
		args := append([]string{"pack-objects", "--stdout", "--revs"}, flags...)
		raw := r.git(tip.String()+"\n^"+base.String()+"\n", args...)
		out = append(out, []byte(raw[:len(raw)-sha1.Size]))
	}
	return out
}

// Every object ReadPack keeps is stored under the hash of its own type and
// content. That's why a pack can't substitute a tree for one GitHub has.
func FuzzReadPack(f *testing.F) {
	r, base, code, evil := fuzzRepo(f)
	for _, tip := range []gitref.OID{code, evil} {
		for _, p := range seedPacks(r, tip, base) {
			f.Add(p)
		}
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		p, err := ReadPack(bytes.NewReader(withTrailer(body)))
		if err != nil {
			return
		}
		for id, o := range p.Objects {
			if o.Kind != KindCommit && o.Kind != KindTree {
				t.Fatalf("kept a %s object", o.Kind)
			}
			if got := objectID(o.Kind, o.Data); got != id {
				t.Fatalf("object stored as %s hashes to %s", id, got)
			}
		}
	})
}

// Whatever pack an agent sends, a push whose tip changes a workflow is
// refused, and so is one whose tip changes a protected path. git itself is
// the oracle: the tip's .github/workflows differs from the base's, and the
// code commit's src/main.go does.
func FuzzWorkflowChanges(f *testing.F) {
	r, base, code, evil := fuzzRepo(f)
	if r.git("", "rev-parse", evil.String()+":.github/workflows") == r.git("", "rev-parse", base.String()+":.github/workflows") {
		f.Fatal("the evil commit doesn't change workflows")
	}
	// GitHub's side: every commit and tree in the repo, fetched once.
	all, err := r.fetch([]gitref.OID{base, evil, code})
	if err != nil {
		f.Fatal(err)
	}
	fetch := func(ids []gitref.OID) (map[gitref.OID]Object, error) {
		out := map[gitref.OID]Object{}
		for _, id := range ids {
			if o, ok := all[id]; ok {
				out[id] = o
			}
		}
		return out, nil
	}
	// The Src/ spelling also walks the case-folding match.
	protected := []string{"Src/main.go", "missing/dir/file"}
	pushes := []struct {
		tip       gitref.OID
		protected []string
	}{{evil, nil}, {evil, protected}, {code, protected}}
	for _, seed := range append(seedPacks(r, evil, base), seedPacks(r, code, base)...) {
		// Each seed parses, and the check refuses it, so the property
		// below isn't vacuous.
		p, err := ReadPack(bytes.NewReader(withTrailer(seed)))
		if err != nil {
			f.Fatalf("seed doesn't parse: %v", err)
		}
		for _, push := range pushes {
			u := RefUpdate{Old: gitref.ZeroOID, New: push.tip, Ref: "refs/heads/agent/x"}
			if got, err := WorkflowChanges(p, []RefUpdate{u}, base, push.protected, fetch); err != nil || got[u.Ref] == "" {
				f.Fatalf("seed push isn't refused: %v %v", got, err)
			}
		}
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		p, err := ReadPack(bytes.NewReader(withTrailer(body)))
		if err != nil {
			return // refused before the check
		}
		for _, push := range pushes {
			for _, old := range []gitref.OID{gitref.ZeroOID, base} {
				u := RefUpdate{Old: old, New: push.tip, Ref: "refs/heads/agent/x"}
				refused, err := WorkflowChanges(p, []RefUpdate{u}, base, push.protected, fetch)
				if err != nil {
					continue // the gate refuses the push on an error
				}
				if refused[u.Ref] == "" {
					t.Fatalf("a push of %s from %s, protecting %v, went through", push.tip.Short(), old.Short(), push.protected)
				}
			}
		}
	})
}

// applyDelta runs on attacker-controlled bytes behind zlib, which the pack
// target rarely gets through, so it gets its own target. The gate has no
// recover, so a panic here would stop the broker. A delta that applies
// yields exactly the size it declares.
func FuzzApplyDelta(f *testing.F) {
	base := []byte("hello, world")
	// Source size 12, target size 5, copy 5 bytes from offset 0.
	f.Add(base, []byte{12, 5, 0x80 | 0x01 | 0x10, 0, 5})
	// Source size 12, target size 3, insert "abc".
	f.Add(base, []byte{12, 3, 3, 'a', 'b', 'c'})
	// Copy with the 0x10000 default size against a short base.
	f.Add(base, []byte{12, 0x80, 0x80, 0x04, 0x80})
	f.Fuzz(func(t *testing.T, base, delta []byte) {
		out, err := applyDelta(base, delta)
		if err != nil {
			return
		}
		// The second varint in the delta is the target size.
		d := delta
		for d[0]&0x80 != 0 {
			d = d[1:]
		}
		d = d[1:]
		var size uint64
		for i := uint(0); ; i += 7 {
			size |= uint64(d[0]&0x7f) << i
			if d[0]&0x80 == 0 {
				break
			}
			d = d[1:]
		}
		if uint64(len(out)) != size {
			t.Fatalf("delta declares %d bytes, produced %d", size, len(out))
		}
	})
}

// The broker checks the commands ReadPush parsed, then sends GitHub p.Raw
// and the rest of the body. So Raw must parse back to exactly the commands
// that were checked, and the pack must start right where ReadPush stopped.
func FuzzReadPush(f *testing.F) {
	for _, lines := range [][]string{
		{gitref.ZeroOID.String() + " " + a + " refs/heads/agent/x\x00report-status side-band-64k agent=git/2.56\n", a + " " + b + " refs/heads/agent/y\n"},
		{a + " " + gitref.ZeroOID.String() + " refs/heads/agent/x\x00report-status-v2 delete-refs atomic quiet\n"},
		{a + " " + b + " refs/tags/v1\x00ofs-delta object-format=sha1 session-id=abc\n"},
	} {
		var s strings.Builder
		for _, l := range lines {
			s.WriteString(pkt(l))
		}
		s.WriteString("0000PACK")
		f.Add([]byte(s.String()))
	}
	f.Add([]byte("0000"))
	f.Fuzz(func(t *testing.T, body []byte) {
		r := bufio.NewReader(bytes.NewReader(body))
		p, err := ReadPush(r)
		if err != nil {
			return
		}
		rest, _ := io.ReadAll(r)
		if p.Read > len(body) || !bytes.Equal(rest, body[p.Read:]) {
			t.Fatalf("Read = %d, but %d bytes are left of %d", p.Read, len(rest), len(body))
		}
		again, err := ReadPush(bufio.NewReader(bytes.NewReader(p.Raw)))
		if err != nil {
			t.Fatalf("Raw %q doesn't parse: %v", p.Raw, err)
		}
		if !slices.Equal(again.Updates, p.Updates) || !slices.Equal(again.Capabilities, p.Capabilities) ||
			again.Probe != p.Probe || !bytes.Equal(again.Raw, p.Raw) || again.Read != len(p.Raw) {
			t.Fatalf("checked %+v, but sent %q, which parses as %+v", p, p.Raw, again)
		}
	})
}

// The ledger records exactly the refs ReportStatus says GitHub accepted.
// Reading GitHub's rejections too mustn't change that set for any input,
// so reportStatusAccepted keeps the reader as it was before it read them.
func FuzzReportStatus(f *testing.F) {
	var status bytes.Buffer
	writePkt(&status, "unpack ok\n")
	writePkt(&status, "ok refs/heads/agent/x\n")
	writePkt(&status, "ng refs/heads/agent/y protected branch hook declined\n")
	writePkt(&status, "ng refs/heads/agent/z\n")
	writePkt(&status, "ok refs/heads/agent/w")
	status.WriteString("0000")
	var framed bytes.Buffer
	writePkt(&framed, "\x02remote: hello\n")
	writePkt(&framed, "\x01"+status.String())
	framed.WriteString("0000")
	f.Add(status.Bytes(), false)
	f.Add(framed.Bytes(), true)
	f.Add([]byte("0000"), true)
	f.Fuzz(func(t *testing.T, body []byte, sideBand bool) {
		got := ReportStatus(body, sideBand)
		if want := reportStatusAccepted(body, sideBand); !reflect.DeepEqual(got.Accepted, want) {
			t.Fatalf("accepted %q, want %q", got.Accepted, want)
		}
		for _, r := range got.Rejected {
			if strings.Contains(r.Ref, " ") {
				t.Fatalf("rejected ref %q holds a space", r.Ref)
			}
		}
	})
}

// reportStatusAccepted is ReportStatus as it was when it returned only the
// accepted refs.
func reportStatusAccepted(body []byte, sideBand bool) []string {
	r := bufio.NewReader(bytes.NewReader(body))
	var status []byte
	if sideBand {
		for {
			line, flush, _, err := readPkt(r)
			if err != nil || flush {
				break
			}
			if len(line) > 0 && line[0] == 1 {
				status = append(status, line[1:]...)
			}
		}
		r = bufio.NewReader(bytes.NewReader(status))
	}
	var ok []string
	for {
		line, flush, _, err := readPkt(r)
		if err != nil || flush {
			break
		}
		if ref, found := strings.CutPrefix(strings.TrimSuffix(string(line), "\n"), "ok "); found {
			ok = append(ok, ref)
		}
	}
	return ok
}
