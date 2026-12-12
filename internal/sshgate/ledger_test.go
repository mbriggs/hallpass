package sshgate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mbriggs/hallpass/internal/gitref"
)

func mustTestOID(s string) gitref.OID {
	id, err := gitref.ParseOID(s)
	if err != nil {
		panic(err)
	}
	return id
}

func TestLedgerReplaysTips(t *testing.T) {
	a := mustTestOID("1111111111111111111111111111111111111111")
	b := mustTestOID("2222222222222222222222222222222222222222")
	z := gitref.ZeroOID
	path := filepath.Join(t.TempDir(), "branches.jsonl")
	// A line from before tips were recorded names the branch but matches
	// no push. A corrupt line, or one with a bad repo, is skipped without
	// losing the lines after it.
	os.WriteFile(path, []byte("not json\n"+`{"repo":"nope","branch":"x","tip":"`+a.String()+`"}`+"\n"+
		`{"repo":"acme/widgets","branch":"old","created":"2026-11-01T00:00:00Z"}`+"\n"), 0o600)
	repo := gitref.Repo{Owner: "acme", Name: "widgets"}
	l := OpenLedger(path)
	for _, step := range []struct {
		branch string
		tip    gitref.OID
	}{
		{"fix", a}, {"fix", b}, {"gone", a}, {"gone", z},
	} {
		if err := l.Record(repo, step.branch, step.tip, "test"); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range []*Ledger{l, OpenLedger(path)} {
		for branch, want := range map[string]gitref.OID{"fix": b, "gone": z, "old": z, "never": z} {
			if got := l.Tip(repo, branch); got != want {
				t.Errorf("Tip(%s) = %s, want %s", branch, got, want)
			}
		}
		if got := l.Branches(repo); len(got) != 2 || got["fix"] != b {
			t.Errorf("Branches = %v, want fix and old", got)
		}
	}
}

func TestLedgerRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	path := filepath.Join(dir, "branches.jsonl")
	os.Symlink(target, path)
	err := OpenLedger(path).Record(gitref.Repo{Owner: "acme", Name: "widgets"}, "fix", mustTestOID("1111111111111111111111111111111111111111"), "test")
	if err == nil {
		t.Error("Record wrote through a symlink")
	}
	if _, err := os.Stat(target); err == nil {
		t.Error("the symlink's target was created")
	}
}

func TestLedgerContinuesPastOversizedLine(t *testing.T) {
	tip1 := mustTestOID("3333333333333333333333333333333333333333")
	tip2 := mustTestOID("4444444444444444444444444444444444444444")
	path := filepath.Join(t.TempDir(), "branches.jsonl")
	// Exercise both a line past bufio.Reader's 64 KiB buffer (128 KiB) and a
	// line past maxLedgerLine (1 MiB) that hits the discard loop.
	medium := `{"corrupt":"` + strings.Repeat("x", 128<<10) + `"}` + "\n"
	good1 := `{"repo":"acme/widgets","branch":"after-medium","tip":"` + tip1.String() + `"}` + "\n"
	huge := `{"corrupt":"` + strings.Repeat("y", maxLedgerLine+(64<<10)) + `"}` + "\n"
	good2 := `{"repo":"acme/widgets","branch":"after-huge","tip":"` + tip2.String() + `"}` + "\n"
	if err := os.WriteFile(path, []byte(medium+good1+huge+good2), 0o600); err != nil {
		t.Fatal(err)
	}
	l := OpenLedger(path)
	repo := gitref.Repo{Owner: "acme", Name: "widgets"}
	if got := l.Tip(repo, "after-medium"); got != tip1 {
		t.Errorf("Tip(after-medium) = %s, want %s", got, tip1)
	}
	if got := l.Tip(repo, "after-huge"); got != tip2 {
		t.Errorf("Tip(after-huge) = %s, want %s", got, tip2)
	}
}

func TestLedgerRecoversAfterTornTail(t *testing.T) {
	tip1 := mustTestOID("1111111111111111111111111111111111111111")
	tip2 := mustTestOID("2222222222222222222222222222222222222222")
	tip3 := mustTestOID("3333333333333333333333333333333333333333")
	repo := gitref.Repo{Owner: "acme", Name: "widgets"}

	t.Run("partial json without trailing newline", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "branches.jsonl")
		// Simulate an earlier valid record followed by a partial ENOSPC write
		// with no trailing newline.
		seed := `{"repo":"acme/widgets","branch":"gone","tip":"` + tip1.String() + `"}` + "\n" +
			`{"repo":"acme/widgets","branch":"torn","tip":"1111`
		if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		l := OpenLedger(path)
		if err := l.Record(repo, "after-torn", tip2, "test"); err != nil {
			t.Fatal(err)
		}
		if err := l.Record(repo, "gone", gitref.ZeroOID, "test"); err != nil {
			t.Fatal(err)
		}
		replayed := OpenLedger(path)
		if got := replayed.Tip(repo, "after-torn"); got != tip2 {
			t.Errorf("Tip(after-torn) = %s, want %s", got, tip2)
		}
		if got := replayed.Tip(repo, "gone"); got != gitref.ZeroOID {
			t.Errorf("Tip(gone) = %s, want zero (deleted)", got)
		}
		if got := replayed.Tip(repo, "torn"); got != gitref.ZeroOID {
			t.Errorf("Tip(torn) = %s, want zero (torn line skipped)", got)
		}
	})

	t.Run("delete immediately after torn tail", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "branches.jsonl")
		seed := `{"repo":"acme/widgets","branch":"gone","tip":"` + tip1.String() + `"}` + "\n" +
			`{"repo":"acme/widgets","branch":"torn"`
		if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		l := OpenLedger(path)
		if err := l.Record(repo, "gone", gitref.ZeroOID, "test"); err != nil {
			t.Fatal(err)
		}
		replayed := OpenLedger(path)
		if got := replayed.Tip(repo, "gone"); got != gitref.ZeroOID {
			t.Errorf("Tip(gone) = %s, want zero (delete survived torn tail)", got)
		}
	})

	t.Run("valid json without trailing newline", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "branches.jsonl")
		seed := `{"repo":"acme/widgets","branch":"keep","tip":"` + tip1.String() + `"}`
		if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		l := OpenLedger(path)
		if err := l.Record(repo, "next", tip3, "test"); err != nil {
			t.Fatal(err)
		}
		replayed := OpenLedger(path)
		if got := replayed.Tip(repo, "keep"); got != tip1 {
			t.Errorf("Tip(keep) = %s, want %s", got, tip1)
		}
		if got := replayed.Tip(repo, "next"); got != tip3 {
			t.Errorf("Tip(next) = %s, want %s", got, tip3)
		}
	})
}
