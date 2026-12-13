package config

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mbriggs/hallpass/internal/apipolicy"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/op"
)

func TestAllowed(t *testing.T) {
	c := &Config{
		Token: &Token{Secret: "file:/x", Source: "pat"},
		SSH:   &Key{Key: "file:/y"},
		Repos: []Repo{
			{Match: "acme/*"},
			{Match: "acme/payments", Access: "read"},
			{Match: "mbriggs/*"},
		},
	}
	cases := []struct {
		repo  string
		ok    bool
		write bool
	}{
		{"acme/widgets", true, true},
		{"ACME/Payments", true, false},
		{"mbriggs/dots", true, true},
		{"acmex/foo", false, false},
		{"other/repo", false, false},
	}
	for _, tc := range cases {
		r, _ := gitref.ParseRepo(tc.repo)
		got, ok := c.Allowed(r)
		if ok != tc.ok || got.Write != tc.write {
			t.Errorf("Allowed(%s) = %+v, %v", tc.repo, got, ok)
		}
	}
}

// Legacy repo.via was removed in v2 and is rejected as an unknown setting.
func TestLoadRefusesLegacyVia(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hallpass.toml")
	os.WriteFile(path, []byte("[[repo]]\nmatch = \"mbriggs/*\"\nvia = \"ssh\"\n"), 0o644)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "repo.via") {
		t.Fatalf("Load = %v, want error naming repo.via", err)
	}
}

// A key the config has no setting for is refused at load and named, since
// ignoring it would leave whatever it meant to restrict open.
func TestLoadRefusesUnknownKeys(t *testing.T) {
	for _, tc := range []struct {
		name, toml, want string
	}{
		{"misspelled access", "[[repo]]\nmatch = \"acme/x\"\nacess = \"read\"\n", "repo.acess"},
		{"misspelled repo protected_paths", "[[repo]]\nmatch = \"acme/x\"\nprotected_path = [\"CODEOWNERS\"]\n", "repo.protected_path"},
		{"misspelled deny", "denny = [\"pr.create\"]\n", "denny"},
		{"unknown table", "[tokn]\nsecret = \"file:/x\"\n", "tokn;"},
		// protected_branches after the [[repo]] tables lands in the last
		// one, where it would protect nothing.
		{"top-level key after [[repo]]", "[[repo]]\nmatch = \"acme/x\"\n\nprotected_branches = [\"staging\"]\n", "go above the first [[repo]]"},
	} {
		path := filepath.Join(t.TempDir(), "hallpass.toml")
		os.WriteFile(path, []byte(tc.toml), 0o644)
		c, err := Load(path)
		if err == nil {
			t.Errorf("%s: loaded %+v", tc.name, c)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to say %q", tc.name, err, tc.want)
		}
	}
}

// protected_branches takes a branch name or a prefix and /*. Anything else
// would match no branch, so it's refused.
func TestProtectedBranches(t *testing.T) {
	for _, p := range []string{"", "*", "/*", "release-*", "deploy*", "release/*/x", "release/**", "refs/heads/staging", "Refs/heads/*", "a..b", "a b", "-x", "x.lock"} {
		if err := (&Config{ProtectedBranches: []string{p}}).Validate(); err == nil {
			t.Errorf("protected branch %q loaded", p)
		}
	}
	ok := &Config{ProtectedBranches: []string{"main", "master", "release/*", "production", "deploy/prod/*", "Staging"}}
	if err := ok.Validate(); err != nil {
		t.Error(err)
	}
}

func TestWriteLoad(t *testing.T) {
	// Write creates the directory, as it does /etc/hallpass on a first
	// install.
	path := filepath.Join(t.TempDir(), "etc", "hallpass.toml")
	if c, err := Load(path); err != nil || c.Token != nil {
		t.Fatalf("missing file: %+v, %v", c, err)
	}
	c := &Config{
		UIDs:    []uint32{1000},
		Token:   &Token{Secret: "tpm:/x", Source: "pat"},
		SSH:     &Key{Key: "file:/y"},
		Signing: &Key{Key: "file:/z"},
		Repos:   []Repo{{Match: "acme/*"}, {Match: "acme/site", Access: "read"}, {Match: "acme/api", Access: "write"}},
	}
	if err := c.Write(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || len(got.Repos) != 3 || got.UIDs[0] != 1000 {
		t.Fatalf("Load = %+v, %v", got, err)
	}
	for _, bad := range []*Config{
		{Token: &Token{Secret: "/x", Source: "pat"}},
		{Token: &Token{Secret: "tpm:/x", Source: "paste"}},
		{SSH: &Key{Key: "y"}},
		{Repos: []Repo{{Match: "acme/x", Access: "admin"}}},
		{Repos: []Repo{{Match: "acme"}}},
		{Allow: []Grant{"pr.mrege"}},
		{Repos: []Repo{{Match: "acme/x", Deny: []Grant{"nope"}}}},
		{Allow: []Grant{Grant(op.Labels)}, Deny: []Grant{Grant(op.Labels)}},
		{Allow: []Grant{"read:actions/secrets"}},
		{Allow: []Grant{"field:Repository.tempCloneToken"}},
		{Allow: []Grant{"field:Repository.issues"}},
		{Allow: []Grant{"nope:x"}},
		{Repos: []Repo{{Match: "acme/x", Allow: []Grant{"field:Repository.hasProjectsEnabled"}}}},
	} {
		if err := bad.Write(path); err == nil {
			t.Errorf("wrote %+v", bad)
		}
	}
	// A missing SSH key mustn't end the walk before the signing key.
	if err := (&Config{Signing: &Key{Key: "z"}}).Validate(); err == nil {
		t.Fatal("a bad signing key passed when there's no SSH key")
	}
}

func TestPolicyLayers(t *testing.T) {
	c := &Config{
		Allow: []Grant{Grant(op.WorkflowRerun), Grant(op.Labels)},
		Deny:  []Grant{Grant(op.IssueCreate)},
		Repos: []Repo{
			{Match: "acme/*", Deny: []Grant{Grant(op.Labels)}},
			{Match: "acme/site", Allow: []Grant{Grant(op.PushDefault), Grant(op.Labels)}},
			{Match: "mbriggs/dots"},
		},
	}
	cases := []struct {
		repo string
		o    op.Op
		on   bool
		from string
	}{
		{"mbriggs/dots", op.PRCreate, true, "default"},
		{"mbriggs/dots", op.PRMerge, false, "default"},
		{"mbriggs/dots", op.Assign, false, "default"},
		{"mbriggs/dots", op.WorkflowRerun, true, "global"},
		{"mbriggs/dots", op.IssueCreate, false, "global"},
		{"mbriggs/dots", op.Labels, true, "global"},
		{"acme/api", op.Labels, false, "acme/*"},
		{"acme/api", op.WorkflowRerun, true, "global"},
		{"acme/site", op.Labels, true, "acme/site"},
		{"acme/site", op.PushDefault, true, "acme/site"},
		{"acme/api", op.PushDefault, false, "default"},
	}
	for _, tc := range cases {
		r, _ := gitref.ParseRepo(tc.repo)
		ds, ok := c.Decide(r)
		if !ok {
			t.Fatalf("%s isn't covered", tc.repo)
		}
		i := slices.IndexFunc(ds, func(d Decision) bool { return d.Op == tc.o })
		if d := ds[i]; d.On != tc.on || d.From != tc.from {
			t.Errorf("%s %s = %+v, want on=%v from %s", tc.repo, tc.o, d, tc.on, tc.from)
		}
		rule, _ := c.Allowed(r)
		if rule.Ops.Has(tc.o) != tc.on {
			t.Errorf("%s: Allowed disagrees with Decide on %s", tc.repo, tc.o)
		}
	}
}

// API grants sit in the same lists as operations, survive a write and a
// load, and layer the way operations do.
func TestAPIGrants(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hallpass.toml")
	in := &Config{
		Allow: []Grant{Grant(op.Labels), "read:deployments", "field:Repository.hasProjectsEnabled"},
		Deny:  []Grant{"field:Repository.description"},
		Repos: []Repo{
			{Match: "acme/*", Deny: []Grant{"read:deployments"}},
			{Match: "acme/site", Allow: []Grant{"read:deployments"}, Deny: []Grant{"read:actions/runs/#/logs"}},
			{Match: "mbriggs/dots"},
		},
	}
	if err := in.Write(path); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Allow, in.Allow) || !slices.Equal(c.Repos[1].Deny, in.Repos[1].Deny) {
		t.Fatalf("round trip: %+v", c)
	}
	if rule, _ := c.Allowed(gitref.Repo{Owner: "mbriggs", Name: "dots"}); !rule.Ops.Has(op.Labels) {
		t.Errorf("API grants disturbed the operations")
	}
	g := c.Grants()
	if !g.Fields["Repository.hasProjectsEnabled"] || g.Fields["Repository.description"] {
		t.Errorf("fields = %v", g.Fields)
	}
	for _, tc := range []struct {
		repo, path string
		ok         bool
	}{
		{"mbriggs/dots", "deployments", true},       // global allow
		{"acme/api", "deployments", false},          // acme/* deny beats global
		{"acme/site", "deployments", true},          // exact allow beats acme/*
		{"acme/site", "actions/runs/5/logs", false}, // exact deny of a built-in
		{"acme/api", "actions/runs/5/logs", true},   // the built-in elsewhere
	} {
		_, err := apipolicy.ClassifyREST("GET", "/repos/"+tc.repo+"/"+tc.path, nil, g)
		if tc.ok != (err == nil) {
			t.Errorf("%s %s: err = %v", tc.repo, tc.path, err)
		}
	}
}

// Protected paths add up across layers: a narrower entry adds paths and
// can't remove one a broader layer protects.
func TestProtectedPathsAdd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hallpass.toml")
	os.WriteFile(path, []byte(`protected_paths = ["scripts/deploy.sh"]

[[repo]]
match = "acme/*"
protected_paths = [".github/actions"]

[[repo]]
match = "acme/widgets"
protected_paths = ["CODEOWNERS"]

[[repo]]
match = "mbriggs/*"
`), 0o644)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for repo, want := range map[string][]string{
		"acme/widgets": {"scripts/deploy.sh", ".github/actions", "CODEOWNERS"},
		"acme/gadgets": {"scripts/deploy.sh", ".github/actions"},
		"mbriggs/dots": {"scripts/deploy.sh"},
	} {
		r, _ := gitref.ParseRepo(repo)
		if rule, _ := c.Allowed(r); !slices.Equal(rule.Paths, want) {
			t.Errorf("%s: paths %v, want %v", repo, rule.Paths, want)
		}
	}
}

// A path the check would read some other way than as one file or
// directory from the root is refused at load.
func TestProtectedPathsRefused(t *testing.T) {
	for _, p := range []string{"", "/scripts", "scripts/", "a//b", "./a", "a/../b", "..", ".github/*.yml", "a?", "[ab]", `a\b`, "a\nb"} {
		for name, c := range map[string]*Config{
			"global": {ProtectedPaths: []string{p}},
			"repo":   {Repos: []Repo{{Match: "acme/*", ProtectedPaths: []string{p}}}},
		} {
			if err := c.Validate(); err == nil {
				t.Errorf("%s path %q loaded", name, p)
			}
		}
	}
	// Only one of two entries for a repo applies, so its paths would be
	// shown and not enforced.
	twice := &Config{Repos: []Repo{{Match: "me/app", ProtectedPaths: []string{"deploy"}}, {Match: "Me/App"}}}
	if err := twice.Validate(); err == nil {
		t.Error("two entries for one repo loaded")
	}
	ok := &Config{ProtectedPaths: []string{"CODEOWNERS", ".github/actions", "scripts/deploy.sh", "a b/c-d_e.f"}}
	if err := ok.Validate(); err != nil {
		t.Error(err)
	}
}

func TestSnapshotIsolationAndParity(t *testing.T) {
	c := &Config{
		UIDs:              []uint32{1000},
		ProtectedBranches: []string{"main", "release/*"},
		ProtectedPaths:    []string{"scripts/deploy.sh"},
		Allow:             []Grant{"pr.merge", "field:Repository.hasProjectsEnabled"},
		Deny:              []Grant{"labels"},
		Token:             &Token{Login: "octocat"},
		Repos: []Repo{
			{Match: "acme/*", Access: "read", Allow: []Grant{"read:deployments"}, Deny: []Grant{"anonymous"}, ProtectedPaths: []string{".github/actions"}},
			{Match: "acme/widgets", Access: "write", Allow: []Grant{"labels"}, ProtectedPaths: []string{"CODEOWNERS"}},
		},
	}
	snap := c.Snapshot()

	for _, name := range []string{"acme/widgets", "acme/gadgets", "other/repo"} {
		repo, _ := gitref.ParseRepo(name)
		wantRule, wantOK := c.Allowed(repo)
		gotRule, gotOK := snap.Allowed(repo)
		if gotOK != wantOK || gotRule.Write != wantRule.Write || gotRule.Ops != wantRule.Ops || !slices.Equal(gotRule.Paths, wantRule.Paths) {
			t.Errorf("%s: Snapshot.Allowed = (%+v, %v), want (%+v, %v)", name, gotRule, gotOK, wantRule, wantOK)
		}
		if got, want := snap.Anonymous(&repo), c.Anonymous(&repo); got != want {
			t.Errorf("%s: Snapshot.Anonymous = %v, want %v", name, got, want)
		}
		gotReads := snap.Grants().Reads(repo)
		wantReads := c.Grants().Reads(repo)
		if len(gotReads) != len(wantReads) {
			t.Fatalf("%s: Snapshot.Grants().Reads len = %d, want %d", name, len(gotReads), len(wantReads))
		}
		for i := range gotReads {
			if gotReads[i].From != wantReads[i].From || !slices.Equal(gotReads[i].Allow, wantReads[i].Allow) || !slices.Equal(gotReads[i].Deny, wantReads[i].Deny) {
				t.Errorf("%s: Reads[%d] = %+v, want %+v", name, i, gotReads[i], wantReads[i])
			}
		}
	}
	if !maps.Equal(snap.Grants().Fields, c.Grants().Fields) {
		t.Errorf("Snapshot.Grants().Fields = %v, want %v", snap.Grants().Fields, c.Grants().Fields)
	}
	if snap.Anonymous(nil) != c.Anonymous(nil) {
		t.Errorf("global Anonymous mismatch")
	}

	// Mutating c after Snapshot must not alter the compiled snapshot.
	c.UIDs[0] = 9999
	c.ProtectedBranches[0] = "mutated"
	c.Repos[1].Access = "read"
	c.Repos = nil
	c.Token.Login = "other"

	widgets := gitref.Repo{Owner: "acme", Name: "widgets"}
	rule, ok := snap.Allowed(widgets)
	if !ok || !rule.Write || !rule.Ops.Has(op.Labels) || !rule.Ops.Has(op.PRMerge) {
		t.Errorf("snapshot mutated after source Config changed: (%+v, %v)", rule, ok)
	}
	if !slices.Equal(snap.UIDs(), []uint32{1000}) || snap.TokenLogin() != "octocat" || !slices.Equal(snap.ProtectedBranches(), []string{"main", "release/*"}) {
		t.Errorf("snapshot metadata mutated: uids=%v login=%q branches=%v", snap.UIDs(), snap.TokenLogin(), snap.ProtectedBranches())
	}

	// Mutating values returned by Snapshot accessors must not alter Snapshot state.
	origPaths := slices.Clone(rule.Paths)
	rule.Paths[0] = "tampered"
	g := snap.Grants()
	g.Fields["Repository.hasProjectsEnabled"] = false
	g.Fields["Repository.injected"] = true
	layers := g.Reads(widgets)
	layers[1].Allow[0] = "tampered"
	layers[0] = apipolicy.ReadLayer{From: "tampered"}

	rule2, _ := snap.Allowed(widgets)
	if !slices.Equal(rule2.Paths, origPaths) {
		t.Errorf("Snapshot.Allowed exposed mutable Paths: got %v, want %v", rule2.Paths, origPaths)
	}
	g2 := snap.Grants()
	if !g2.Fields["Repository.hasProjectsEnabled"] || g2.Fields["Repository.injected"] {
		t.Errorf("Snapshot.Grants exposed mutable Fields: %v", g2.Fields)
	}
	layers2 := g2.Reads(widgets)
	if layers2[0].From != "global" || !slices.Equal(layers2[1].Allow, []string{"deployments"}) {
		t.Errorf("Snapshot.Grants().Reads exposed mutable layers: %+v", layers2)
	}
}
