package broker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mbriggs/hallpass/internal/awssts"
	"github.com/mbriggs/hallpass/internal/config"
)

// A server signs with the key it holds, so a profile that doesn't sign must
// not be handed one.
func TestCredsForLeavesOutWhatAProfileLacks(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	all := Creds{
		Token: []byte("t"), SSH: key, Signing: key,
		AWS:      map[string]awssts.SourceCreds{"diag": {}, "admin": {}},
		Problems: map[string]string{"signing": "x", "aws:admin": "y", "ssh": "z"},
	}
	got := all.For(&config.Config{AWS: []config.AWSProfile{{Name: "diag"}}})
	if got.Signing != nil || got.SSH == nil || len(got.Token) == 0 {
		t.Errorf("signing %v, ssh %v, token %q", got.Signing, got.SSH, got.Token)
	}
	if _, ok := got.AWS["admin"]; ok || len(got.AWS) != 1 {
		t.Errorf("aws %v", got.AWS)
	}
	if len(got.Problems) != 1 || got.Problems["ssh"] != "z" {
		t.Errorf("problems %v", got.Problems)
	}
	if all.For(&config.Config{Signing: &config.Key{}}).Signing == nil {
		t.Error("a profile that signs got no key")
	}
}

func TestProfileWithoutSigningRefuses(t *testing.T) {
	t.Parallel()
	c := &config.Config{Signing: &config.Key{}, Profiles: []config.Profile{{Name: "ci"}}}
	p, err := c.ForProfile("ci")
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Options{Config: p, Creds: (&Creds{}).For(p)})
	if err != nil {
		t.Fatal(err)
	}
	if got := s.sign([]byte("x"), slog.New(slog.DiscardHandler)); !strings.Contains(got.Error, "the ci profile doesn't sign commits") {
		t.Errorf("got %+v", got)
	}
}

// Sockets come and go with the broker, but the directory a container mounted
// stays, until the profile is gone.
func TestProfileDirectoryLastsAsLongAsTheProfile(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "hp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	// A socket systemd passed in is the top level's, whatever its name.
	t.Setenv("LISTEN_PID", "1")
	dir := filepath.Join(root, "profiles", "ci")
	bindOnce := func() os.FileInfo {
		ln, err := ListenProfile(filepath.Join(dir, "gh.sock"))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		c, err := net.Dial("unix", filepath.Join(dir, "gh.sock"))
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o755 {
			t.Errorf("mode %v", fi.Mode())
		}
		return fi
	}
	first := bindOnce()
	cfg := &config.Config{Profiles: []config.Profile{{Name: "ci"}}}
	if err := Sweep(cfg, filepath.Join(root, "profiles"), filepath.Join(root, "state")); err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(first, bindOnce()) {
		t.Error("a restart replaced the directory")
	}
	if err := Sweep(&config.Config{}, filepath.Join(root, "profiles"), filepath.Join(root, "state")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("a removed profile's directory is still there: %v", err)
	}
	if err := os.Symlink(root, filepath.Join(root, "profiles", "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenProfile(filepath.Join(root, "profiles", "link", "gh.sock")); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("bound through a symlink: %v", err)
	}
}

// A profile removed and made again gets nothing the first one had, even when
// no broker ran in between.
func TestSweepTellsProfilesWithOneNameApart(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	sockets, state := filepath.Join(root, "run"), filepath.Join(root, "state")
	cfg := func(id string) *config.Config {
		return &config.Config{Profiles: []config.Profile{{Name: "ci", ID: id}}}
	}
	start := func(c *config.Config) (kept bool) {
		t.Helper()
		if err := Sweep(c, sockets, state); err != nil {
			t.Fatal(err)
		}
		_, err1 := os.Stat(filepath.Join(sockets, "ci", "used"))
		_, err2 := os.Stat(filepath.Join(state, "ci", "branches.jsonl"))
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("sockets: %v, ledger: %v", err1, err2)
		}
		for _, f := range []string{filepath.Join(sockets, "ci", "used"), filepath.Join(state, "ci", "branches.jsonl")} {
			if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return err1 == nil
	}
	for i, step := range []struct {
		id   string
		want bool
	}{{"a", false}, {"a", true}, {"b", false}, {"b", true}, {"", false}, {"", true}, {"c", false}} {
		if got := start(cfg(step.id)); got != step.want {
			t.Errorf("step %d, id %q: kept %v, want %v", i, step.id, got, step.want)
		}
	}
}

// An ID the broker can't read says nothing about whose ledger it is.
func TestSweepKeepsWhatItCantTell(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	// A directory can't be read as a file, whoever runs the test.
	if err := os.MkdirAll(filepath.Join(root, "state", "ci", "id"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Profiles: []config.Profile{{Name: "ci", ID: "a"}}}
	if err := Sweep(cfg, filepath.Join(root, "run"), filepath.Join(root, "state")); err == nil {
		t.Error("swept past an ID it couldn't read")
	}
	if _, err := os.Stat(filepath.Join(root, "state", "ci", "id")); err != nil {
		t.Error(err)
	}
}

// Profiles share the credentials, so their checks share one answer from
// GitHub, but not the rest of a status.
func TestProfilesShareCredentialChecks(t *testing.T) {
	t.Parallel()
	var asked atomic.Int32
	account := NewAccount()
	for _, name := range []string{"", "ci", "docs"} {
		c := &config.Config{SSH: &config.Key{}, Profiles: []config.Profile{{Name: "ci"}, {Name: "docs"}}}
		if name != "" {
			var err error
			if c, err = c.ForProfile(name); err != nil {
				t.Fatal(err)
			}
		}
		s, err := NewServer(Options{Config: c, Account: account, SSHCheck: func() (string, string, error) {
			asked.Add(1)
			return "mbriggs", "github.com:22", nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		st := s.status(t.Context(), true)
		if st.SSH.Login != "mbriggs" || st.Profile != name {
			t.Errorf("%q: got login %q, profile %q", name, st.SSH.Login, st.Profile)
		}
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("asked GitHub %d times, want 1", n)
	}
}
