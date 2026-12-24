package config

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/op"
)

func withCollections() *Config {
	return &Config{
		UIDs:  []uint32{501},
		Allow: []Grant{"labels"},
		Collections: []Collection{
			{Name: "trusted", Allow: []Grant{"pr.merge", "assign", "read:deployments/#"}, ProtectedPaths: []string{"infra"}},
			{Name: "careful", Deny: []Grant{"pr.merge", "labels", "read:deployments/**"}},
		},
		Repos: []Repo{
			{Match: "acme/*", Collections: []string{"trusted"}},
			{Match: "acme/site", Collections: []string{"trusted", "careful"}},
			{Match: "acme/own", Collections: []string{"careful"}, Allow: []Grant{"pr.merge"}},
			{Match: "acme/read", Access: "read", Collections: []string{"trusted"}},
		},
		Profiles: []Profile{{Name: "ci", UIDs: []uint32{2001}, Repos: []Repo{{Match: "acme/site", Collections: []string{"trusted"}}}}},
	}
}

func repo(name string) gitref.Repo { return gitref.Repo{Owner: "acme", Name: name} }

// The snapshot the broker uses and the config the commands explain have to
// agree, and the order an entry names its collections in must not matter.
func TestCollectionLayers(t *testing.T) {
	t.Parallel()
	c := withCollections()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	flipped := withCollections()
	slices.Reverse(flipped.Repos[1].Collections)
	for _, tt := range []struct {
		repo string
		op   op.Op
		want bool
	}{
		{"any", op.PRMerge, true}, // from owner/*
		{"any", op.Labels, true},
		{"site", op.PRMerge, false}, // deny wins between collections
		{"site", op.Labels, false},
		{"site", op.Assign, true},
		{"own", op.PRMerge, true}, // the entry's own list overrides
	} {
		for _, cfg := range []*Config{c, flipped} {
			rule, _ := cfg.Allowed(repo(tt.repo))
			snap, _ := cfg.Snapshot().Allowed(repo(tt.repo))
			if rule.Ops.Has(tt.op) != tt.want || snap.Ops.Has(tt.op) != tt.want {
				t.Errorf("%s in %s: config %v, snapshot %v, want %v", tt.op, tt.repo, rule.Ops.Has(tt.op), snap.Ops.Has(tt.op), tt.want)
			}
		}
	}
	if rule, _ := c.Snapshot().Allowed(repo("read")); rule.Write {
		t.Error("a collection made a read-only repo writable")
	}
	if rule, _ := c.Snapshot().Allowed(repo("any")); !slices.Contains(rule.Paths, "infra") {
		t.Errorf("the collection's path isn't protected: %v", rule.Paths)
	}
	layers := c.Snapshot().Grants().Reads(repo("site"))
	if last := layers[len(layers)-2]; !slices.Equal(last.Deny, []string{"deployments/**"}) {
		t.Errorf("the deny of a wider read pattern doesn't come after the allow: %+v", layers)
	}
	ci, err := c.ForProfile("ci")
	if err != nil {
		t.Fatal(err)
	}
	if rule, _ := ci.Snapshot().Allowed(repo("site")); !rule.Ops.Has(op.PRMerge) {
		t.Error("a profile's entry can't use a collection")
	}
}

func TestCollectionErrors(t *testing.T) {
	t.Parallel()
	for want, change := range map[string]func(*Config){
		`no collection is named "gone"`:     func(c *Config) { c.Repos[0].Collections = []string{"gone"} },
		`profile ci: repo acme/site: no`:    func(c *Config) { c.Profiles[0].Repos[0].Collections = []string{"gone"} },
		"names trusted twice":               func(c *Config) { c.Repos[0].Collections = []string{"trusted", "trusted"} },
		"appears twice":                     func(c *Config) { c.Collections = append(c.Collections, Collection{Name: "careful"}) },
		"not default or global":             func(c *Config) { c.Collections[0].Name = "global" },
		"goes in the global lists":          func(c *Config) { c.Collections[0].Allow = []Grant{"field:Repository.hasProjectsEnabled"} },
		"both allowed and denied":           func(c *Config) { c.Collections[0].Deny = []Grant{"pr.merge"} },
		"collection trusted: protected_pat": func(c *Config) { c.Collections[0].ProtectedPaths = []string{"/etc"} },
	} {
		c := withCollections()
		change(c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
	if err := withCollections().RemoveCollection("careful"); err == nil {
		t.Error("removed a collection that repos use")
	}
}

func change(cs []Change, profile, match string) Change {
	for _, c := range cs {
		if c.Profile == profile && c.Match == match {
			return c
		}
	}
	return Change{}
}

// An edit to a collection reaches every entry that uses it, including through
// the top level's paths, which profiles share.
func TestPlanDiff(t *testing.T) {
	t.Parallel()
	before := withCollections()
	p := Plan{Collections: []Collection{{Name: "trusted", Allow: []Grant{"assign", "push.default"}}}}
	after, err := p.Apply(before)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := Diff(before, after, []string{".github/workflows"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ profile, match string }{{"", "acme/*"}, {"ci", "acme/site"}} {
		got := change(cs, tt.profile, tt.match)
		if !slices.Equal(got.Gains, []op.Op{op.PushDefault}) || !slices.Equal(got.Loses, []op.Op{op.PRMerge}) ||
			!slices.Equal(got.Unprotects, []string{"infra"}) || !slices.Equal(got.ReadsRemoved, []string{"allow read:deployments/#"}) {
			t.Errorf("%v: %+v", tt, got)
		}
	}
	if got := change(cs, "", "acme/read"); len(got.Gains)+len(got.Loses) > 0 {
		t.Errorf("a read-only repo gains or loses writes: %+v", got)
	}
	if before.Collections[0].Allow[0] != "pr.merge" {
		t.Error("applying a plan changed the config it was made from")
	}
}

// Moving a collection can change which of two overlapping patterns wins while
// the same patterns still apply.
func TestDiffShowsReadOrder(t *testing.T) {
	t.Parallel()
	before := &Config{
		Collections: []Collection{{Name: "open", Allow: []Grant{"read:deployments/#"}}, {Name: "shut", Deny: []Grant{"read:deployments/**"}}},
		Repos:       []Repo{{Match: "acme/*", Collections: []string{"open"}}, {Match: "acme/site", Collections: []string{"shut"}}},
	}
	p := Plan{Entries: []PlanEntry{{Use{"", "acme/*"}, []string{"shut"}}, {Use{"", "acme/site"}, []string{"open"}}}}
	after, err := p.Apply(before)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := Diff(before, after, []string{".github/workflows"})
	if err != nil {
		t.Fatal(err)
	}
	if got := change(cs, "", "acme/site").ReadsAdded; !slices.Equal(got, []string{"allow read:deployments/#, now over deny read:deployments/**"}) {
		t.Errorf("the change isn't shown: %+v", cs)
	}
}

func TestPlanEntries(t *testing.T) {
	t.Parallel()
	c := withCollections()
	c.Repos[0].Access = "read"
	after, err := (&Plan{Entries: []PlanEntry{{Use{"", "acme/new"}, []string{"careful"}}}}).Apply(c)
	if err != nil {
		t.Fatal(err)
	}
	if r := after.Repos[len(after.Repos)-1]; r.Match != "acme/new" || r.Access != "read" {
		t.Errorf("the new entry is %+v, want owner/*'s access", r)
	}
	for _, u := range []Use{{"", "other/repo"}, {"gone", "acme/site"}, {"", "acme/\x1b[2J"}, {"", "acme/site.git"}, {"", "acme/site/"}, {"", "acme/*x"}} {
		if _, err := (&Plan{Entries: []PlanEntry{{u, []string{"careful"}}}}).Apply(c); err == nil || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("%+v: %v", u, err)
		}
	}
	if _, err := (&Plan{Base: "other"}).Apply(c); !errors.Is(err, ErrStale) {
		t.Errorf("a plan for another config: %v", err)
	}
}

func TestParsePlan(t *testing.T) {
	t.Parallel()
	if _, err := ParsePlan([]byte(`{"version":1,"base":"x","entries":[{"profile":"","match":"a/b","collections":["c"]}]}`)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"version":2}`, `{"version":1} {}`, `{"version":1,"uids":[0]}`,
		`{"version":1,"entries":[{"match":"a/b","access":"write"}]}`, `{"version":1,"collections":[{"name":"x","access":"write"}]}`,
	} {
		if _, err := ParsePlan([]byte(bad)); err == nil {
			t.Errorf("took %s", bad)
		}
	}
}

// Of two commands that read the same config, the second to write must not
// undo the first, and a round trip keeps collections.
func TestWriteRefusesStaleConfig(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "hallpass.toml")
	if err := withCollections().Write(path); err != nil {
		t.Fatal(err)
	}
	first, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Collections) != 2 || len(first.Repos[1].Collections) != 2 {
		t.Fatalf("the round trip lost collections: %+v", first)
	}
	first.Allow = nil
	if err := first.Write(path); err != nil {
		t.Fatal(err)
	}
	if err := second.Write(path); !errors.Is(err, ErrChanged) {
		t.Errorf("the second write: %v", err)
	}
	// The same command may write twice.
	if err := first.Write(path); err != nil {
		t.Error(err)
	}
	if b, _ := os.ReadFile(path); revisionOf(b) != first.Revision() {
		t.Error("the revision isn't the file's")
	}
}

// Taking away a deny lets a temporary grant it was blocking through.
func TestDiffShowsTemporaryGrants(t *testing.T) {
	t.Parallel()
	before := withCollections()
	before.Repos = []Repo{{Match: "acme/*", Collections: []string{"careful"}}}
	hour := time.Now().Add(time.Hour)
	before.Timed = []TimedGrant{
		{Repo: "acme/ended", Allow: []Grant{"pr.merge"}, Expires: time.Now().Add(-time.Hour)},
		{Profile: "ci", Repo: "acme/elsewhere", Allow: []Grant{"pr.merge"}, Expires: hour},
	}
	before.Timed = append(before.Timed, TimedGrant{Repo: "acme/new", Allow: []Grant{"pr.merge"}, Expires: hour})
	after, err := (&Plan{Entries: []PlanEntry{{Use{"", "acme/*"}, nil}}}).Apply(before)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := Diff(before, after, []string{".github/workflows"})
	if err != nil {
		t.Fatal(err)
	}
	if got := change(cs, "", "acme/new"); !slices.Contains(got.Gains, op.PRMerge) || got.When != UntilGrantsEnd {
		t.Errorf("the grant isn't shown: %+v", cs)
	}

	for _, c := range cs {
		if c.Match == "acme/ended" || (c.Match == "acme/elsewhere" && c.Profile == "") {
			t.Errorf("a grant that doesn't apply is shown: %+v", c)
		}
	}

	// Under a grant, allowing the same things for good changes nothing until
	// the grant ends.
	before = after
	before.Timed[2].Allow = []Grant{"pr.merge", "read:deployments/#"}
	after = before.clone()
	after.Repos[0].Collections = []string{"trusted"}
	if cs, err = Diff(before, after, nil); err != nil {
		t.Fatal(err)
	}
	var lasting Change
	for _, c := range cs {
		if c.Match == "acme/new" && c.When == AfterGrantsEnd {
			lasting = c
		}
	}
	if !slices.Contains(lasting.Gains, op.PRMerge) || !slices.Equal(lasting.ReadsAdded, []string{"allow read:deployments/#"}) {
		t.Errorf("the lasting gain isn't shown: %+v", cs)
	}
	if now := change(cs, "", "acme/new"); now.When != UntilGrantsEnd || slices.Contains(now.Gains, op.PRMerge) {
		t.Errorf("shown as a gain now: %+v", now)
	}
}

// GitHub allows a repo named "-", and owner/* must not be mistaken for it.
func TestDiffWildcardIsNoRepo(t *testing.T) {
	t.Parallel()
	before := withCollections()
	before.Repos = []Repo{{Match: "acme/*", Collections: []string{"careful"}}, {Match: "acme/-", Deny: []Grant{"pr.merge"}}}
	after := before.clone()
	after.Repos[0].Collections = []string{"trusted"}
	cs, err := Diff(before, after, []string{".github/workflows"})
	if err != nil {
		t.Fatal(err)
	}
	if got := change(cs, "", "acme/*"); !slices.Contains(got.Gains, op.PRMerge) {
		t.Errorf("%+v", cs)
	}
}

// A path that something else still protects isn't opened.
func TestDiffPathsStillProtected(t *testing.T) {
	t.Parallel()
	before := withCollections()
	before.ProtectedPaths = []string{"infra"}
	before.Collections[0].ProtectedPaths = []string{"infra/prod", ".github/workflows/ci.yml", "docs"}
	after := before.clone()
	after.Collections[0].ProtectedPaths = nil
	cs, err := Diff(before, after, []string{".github/workflows"})
	if err != nil {
		t.Fatal(err)
	}
	if got := change(cs, "", "acme/*").Unprotects; !slices.Equal(got, []string{"docs"}) {
		t.Errorf("unprotects %v", got)
	}
	if got := change(cs, "", "acme/read").Unprotects; len(got) > 0 {
		t.Errorf("a read-only repo unprotects %v", got)
	}
}

// What a command publishes has to match the file, so nothing else may save
// until it's done.
func TestCommitPublishesUnderTheLock(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "hallpass.toml")
	c := withCollections()
	other := make(chan error, 1)
	err := c.Commit(path, func() error {
		go func() { other <- withCollections().Write(path) }()
		select {
		case err := <-other:
			t.Errorf("another command saved during publish: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-other; err != nil {
		t.Error(err)
	}
	// An agent that could open the lock could hold it.
	if fi, err := os.Stat(path + ".lock"); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the lock file: %v, %v", fi, err)
	}
}
