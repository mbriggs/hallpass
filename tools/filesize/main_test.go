package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	root := t.TempDir()
	for name, lines := range map[string]int{
		"ok.go": 500, "big.go": 501, "ok_test.go": 1000, "big_test.go": 1001,
		"held.go": 700, "grew.go": 701, "shrank.go": 600, "fits.go": 400,
		".claude/worktrees/x/big.go": 900, "notes.md": 5000,
	} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(strings.Repeat("\n", lines)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := check(root, map[string]int{"held.go": 700, "grew.go": 700, "shrank.go": 700, "fits.go": 700, "gone.go": 700})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"big.go has 501", "big_test.go has 1001", "fits.go is down to 400", "gone.go is gone", "grew.go has 701", "shrank.go is down to 600"}
	if len(got) != len(want) {
		t.Fatalf("got %d problems, want %d:\n%s", len(got), len(want), strings.Join(got, "\n"))
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("got %q, want it to start with %q", got[i], want[i])
		}
	}
}
