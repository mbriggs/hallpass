package config

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/op"
)

func withProfile(change func(*Config)) *Config {
	c := &Config{
		UIDs:              []uint32{501},
		ProtectedBranches: []string{"main"},
		ProtectedPaths:    []string{"scripts/deploy.sh"},
		Allow:             []Grant{"pr.merge"},
		Deny:              []Grant{"comment", "pr.edit"},
		Token:             &Token{Secret: "file:/t", Source: "pat", Login: "me"},
		SSH:               &Key{Key: "file:/s"},
		Signing:           &Key{Key: "file:/g"},
		Repos:             []Repo{{Match: "acme/widgets", ProtectedPaths: []string{"infra"}, Allow: []Grant{"labels"}}, {Match: "acme/secret"}},
		AWS: []AWSProfile{
			{Name: "diag", RoleARN: "arn:aws:iam::123456789012:role/diag", Region: "us-east-1", Secret: "file:/a"},
			{Name: "admin", RoleARN: "arn:aws:iam::123456789012:role/admin", Region: "us-east-1", Secret: "file:/b"},
		},
		Profiles: []Profile{{
			Name: "ci", UIDs: []uint32{2001}, ProtectedBranches: []string{"release/*"}, ProtectedPaths: []string{"docs"},
			Allow: []Grant{"pr.edit"}, AWS: []string{"diag"}, Repos: []Repo{{Match: "acme/widgets"}},
		}},
	}
	if change != nil {
		change(c)
	}
	return c
}

// A profile gets only what it lists, under everything the top level protects.
func TestProfileTakesOnlyWhatItLists(t *testing.T) {
	t.Parallel()
	c := withProfile(nil)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p, err := c.ForProfile("ci")
	if err != nil {
		t.Fatal(err)
	}
	s := p.Snapshot()
	if !slices.Equal(s.UIDs(), []uint32{2001}) || s.Profile() != "ci" {
		t.Errorf("uids %v, profile %q", s.UIDs(), s.Profile())
	}
	if _, ok := s.Allowed(gitref.Repo{Owner: "acme", Name: "secret"}); ok {
		t.Error("the profile has the top level's repo")
	}
	rule, ok := s.Allowed(gitref.Repo{Owner: "acme", Name: "widgets"})
	if !ok {
		t.Fatal("the profile lacks its own repo")
	}
	for o, want := range map[op.Op]bool{op.PRMerge: false, op.Labels: false, op.Comment: false, op.PREdit: true, op.PRCreate: true} {
		if rule.Ops.Has(o) != want {
			t.Errorf("%s = %v, want %v", o, !want, want)
		}
	}
	for _, path := range []string{"scripts/deploy.sh", "infra", "docs"} {
		if !slices.Contains(rule.Paths, path) {
			t.Errorf("%s isn't protected: %v", path, rule.Paths)
		}
	}
	if got := s.ProtectedBranches(); !slices.Equal(got, []string{"main", "release/*"}) {
		t.Errorf("protected branches %v", got)
	}
	if s.Signing() != nil || len(s.AWSProfiles()) != 1 || s.TokenLogin() != "me" {
		t.Errorf("signing %v, aws %v, login %q", s.Signing(), s.AWSProfiles(), s.TokenLogin())
	}
	// The top level is as it was.
	top := c.Snapshot()
	if rule, _ := top.Allowed(gitref.Repo{Owner: "acme", Name: "widgets"}); !rule.Ops.Has(op.PRMerge) || slices.Contains(rule.Paths, "docs") {
		t.Errorf("the profile changed the top level: %+v", rule)
	}
}

func TestProfileValidation(t *testing.T) {
	t.Parallel()
	for want, change := range map[string]func(*Config){
		"appears twice":            func(c *Config) { c.Profiles = append(c.Profiles, c.Profiles[0]) },
		"profile name \"default\"": func(c *Config) { c.Profiles[0].Name = "default" },
		"profile name \"../x\"":    func(c *Config) { c.Profiles[0].Name = "../x" },
		"uids is empty":            func(c *Config) { c.Profiles[0].UIDs = nil },
		"no [[aws]] entry":         func(c *Config) { c.Profiles[0].AWS = []string{"nope"} },
		"no operation is named":    func(c *Config) { c.Profiles[0].Allow = []Grant{"nope"} },
		"belongs to the top level": func(c *Config) { c.Profiles[0].UIDs = []uint32{501} },
		"belongs to profile b": func(c *Config) {
			c.Profiles = append(c.Profiles, Profile{Name: "b", UIDs: []uint32{2001}})
		},
		"at most 8": func(c *Config) { c.Profiles = make([]Profile, 9) },
	} {
		if err := withProfile(change).Validate(); err == nil || !strings.Contains(err.Error(), strings.Trim(want, " ")) {
			t.Errorf("%s: got %v", want, err)
		}
	}
	shared := withProfile(func(c *Config) { c.Profiles[0].UIDs, c.Profiles[0].SharedUID = []uint32{501}, true })
	if err := shared.Validate(); err != nil {
		t.Error(err)
	}
}

// A command that edits a profile's lists changes nothing else, and the file
// reads back the same.
func TestProfileEditsRoundTrip(t *testing.T) {
	t.Parallel()
	c := withProfile(nil)
	rules, err := c.Rules("ci")
	if err != nil {
		t.Fatal(err)
	}
	rules.Repos = append(rules.Repos, Repo{Match: "acme/tools", Access: "read"})
	rules.Allow = append(rules.Allow, "labels")
	if err := c.SetRules(rules); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "hallpass.toml")
	if err := c.Write(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	p := got.Profiles[0]
	if len(p.Repos) != 2 || !slices.Contains(p.Allow, "labels") || !slices.Equal(p.AWS, []string{"diag"}) || !slices.Equal(p.ProtectedPaths, []string{"docs"}) {
		t.Errorf("profile reads back as %+v", p)
	}
	if len(got.Repos) != 2 || slices.Contains(got.Allow, "labels") || !slices.Equal(got.UIDs, []uint32{501}) {
		t.Errorf("top level reads back as %+v", got)
	}
	if _, err := c.Rules("nope"); err == nil {
		t.Error("Rules found a profile that isn't there")
	}
}

// Following a refusal's advice must change the profile that refused.
func TestAdviceNamesTheProfile(t *testing.T) {
	t.Parallel()
	c := withProfile(nil)
	p, _ := c.ForProfile("ci")
	const bin = "sudo /opt/hallpass/bin/hallpass "
	for in, want := range map[string]string{
		"To allow it: " + bin + "allow acme/x":                        "To allow it: " + bin + "--profile ci allow acme/x",
		"To allow it: " + bin + "policy allow pr.merge --repo acme/x": "To allow it: " + bin + "--profile ci policy allow pr.merge --repo acme/x",
		"as it is: " + bin + "ledger add acme/x b abc":                "as it is: " + bin + "--profile ci ledger add acme/x b abc",
		"Get one: " + bin + "login":                                   "Get one: " + bin + "login",
	} {
		if got := p.Snapshot().Advise(in); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		if got := c.Snapshot().Advise(in); got != in {
			t.Errorf("top level: got %q, want %q", got, in)
		}
	}
}

// Sharing a uid takes every profile that has it, in whatever order they come.
func TestEachSharerAcceptsIt(t *testing.T) {
	t.Parallel()
	for _, accept := range [][2]bool{{false, false}, {true, false}, {false, true}, {true, true}} {
		c := &Config{Profiles: []Profile{
			{Name: "a", UIDs: []uint32{2001}, SharedUID: accept[0]},
			{Name: "b", UIDs: []uint32{2001}, SharedUID: accept[1]},
		}}
		if err := c.Validate(); (err == nil) != (accept[0] && accept[1]) {
			t.Errorf("%v: %v", accept, err)
		}
	}
}

func TestRemoveAWSProfileLeavesNoName(t *testing.T) {
	t.Parallel()
	c := &Config{AWS: []AWSProfile{{Name: "diag"}, {Name: "x"}}, Profiles: []Profile{{Name: "a", AWS: []string{"diag", "x"}}}}
	if _, err := c.RemoveAWSProfile("diag"); err != nil {
		t.Fatal(err)
	}
	if got := c.Profiles[0].AWS; !slices.Equal(got, []string{"x"}) {
		t.Errorf("profile a still has %v", got)
	}
}
