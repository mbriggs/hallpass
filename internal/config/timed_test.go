package config

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mbriggs/hallpass/internal/apipolicy"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/op"
)

var widgets = gitref.Repo{Owner: "acme", Name: "widgets"}

func readsOn(s *Snapshot, pattern string) bool {
	on := false
	for _, l := range s.Grants().Reads(widgets) {
		if slices.Contains(l.Allow, pattern) {
			on = true
		}
		if slices.Contains(l.Deny, pattern) {
			on = false
		}
	}
	return on
}

// A grant ends on time in a broker that keeps running.
func TestTimedGrantEndsOnTime(t *testing.T) {
	t.Parallel()
	now := time.Now()
	c := &Config{
		Repos: []Repo{{Match: "acme/*"}},
		Timed: []TimedGrant{{Repo: "Acme/Widgets", Allow: []Grant{"pr.merge", "read:environments"}, Expires: now.Add(time.Hour)}},
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	s := c.Snapshot()
	for after, want := range map[time.Duration]bool{0: true, 59 * time.Minute: true, time.Hour: false, 48 * time.Hour: false} {
		s.now = func() time.Time { return now.Add(after) }
		rule, _ := s.Allowed(widgets)
		if rule.Ops.Has(op.PRMerge) != want || readsOn(s, "environments") != want || (len(s.Timed()) == 1) != want {
			t.Errorf("after %v: merge %v, read %v, listed %v; want %v", after, rule.Ops.Has(op.PRMerge), readsOn(s, "environments"), s.Timed(), want)
		}
		if other, _ := s.Allowed(gitref.Repo{Owner: "acme", Name: "other"}); other.Ops.Has(op.PRMerge) {
			t.Errorf("after %v: the grant reached another repo", after)
		}
	}
}

func TestTimedGrantLosesToDenies(t *testing.T) {
	t.Parallel()
	timed := []TimedGrant{{Repo: "acme/widgets", Allow: []Grant{"pr.merge", "read:environments"}, Expires: time.Now().Add(time.Hour)}}
	deny := []Grant{"pr.merge", "read:environments"}
	for name, c := range map[string]*Config{
		"global": {Deny: deny, Repos: []Repo{{Match: "acme/widgets"}}, Timed: timed},
		"owner":  {Repos: []Repo{{Match: "acme/*", Deny: deny}, {Match: "acme/widgets"}}, Timed: timed},
		"exact":  {Repos: []Repo{{Match: "acme/widgets", Deny: deny}}, Timed: timed},
	} {
		s := c.Snapshot()
		if rule, _ := s.Allowed(widgets); rule.Ops.Has(op.PRMerge) || readsOn(s, "environments") {
			t.Errorf("%s: a temporary grant beat a deny", name)
		}
		if rule, _ := c.Allowed(widgets); rule.Ops.Has(op.PRMerge) {
			t.Errorf("%s: policy show would say it did", name)
		}
	}
	unlisted := &Config{Timed: timed}
	if _, ok := unlisted.Snapshot().Allowed(widgets); ok {
		t.Error("a temporary grant added a repo")
	}
}

func TestTimedGrantStaysInItsProfile(t *testing.T) {
	t.Parallel()
	c := withProfile(nil)
	c.Allow = nil
	c.Timed = []TimedGrant{{Profile: "ci", Repo: "acme/widgets", Allow: []Grant{"pr.merge"}, Expires: time.Now().Add(time.Hour)}}
	p, err := c.ForProfile("ci")
	if err != nil {
		t.Fatal(err)
	}
	in, _ := p.Snapshot().Allowed(widgets)
	out, _ := c.Snapshot().Allowed(widgets)
	if !in.Ops.Has(op.PRMerge) || out.Ops.Has(op.PRMerge) {
		t.Errorf("profile %v, top level %v; want true, false", in.Ops.Has(op.PRMerge), out.Ops.Has(op.PRMerge))
	}
}

func TestAddTimed(t *testing.T) {
	t.Parallel()
	now := time.Now()
	grant := func(repo, name string, d time.Duration) TimedGrant {
		return TimedGrant{Repo: repo, Allow: []Grant{Grant(name)}, Expires: now.Add(d)}
	}
	base := func() *Config {
		return &Config{Deny: []Grant{"comment"}, Repos: []Repo{{Match: "acme/widgets", Allow: []Grant{"labels"}}, {Match: "acme/docs", Access: "read"}}}
	}
	for want, g := range map[string]TimedGrant{
		"isn't in the allowlist":       grant("acme/x", "pr.merge", time.Hour),
		"may only read":                grant("acme/docs", "pr.merge", time.Hour),
		"already sets comment":         grant("acme/widgets", "comment", time.Hour),
		"already sets labels":          grant("acme/widgets", "labels", time.Hour),
		"agents may already open PRs":  grant("acme/widgets", "pr.create", time.Hour),
		"from a minute to 7 days":      grant("acme/widgets", "pr.merge", 8*24*time.Hour),
		"applies to every repo":        grant("acme/widgets", "field:Repository.visibility", time.Hour),
		"no operation is named":        grant("acme/widgets", "pr.mrege", time.Hour),
		"which no policy allows":       grant("acme/widgets", "read:actions/secrets", time.Hour),
		"no profile is named \"nope\"": {Profile: "nope", Repo: "acme/widgets", Allow: []Grant{"pr.merge"}, Expires: now.Add(time.Hour)},
	} {
		if err := base().AddTimed(g, now); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want an error with %q, got %v", want, err)
		}
	}

	c := base()
	c.Timed = []TimedGrant{grant("acme/widgets", "pr.merge", -time.Hour)}
	for _, g := range []TimedGrant{grant("acme/widgets", "pr.merge", 5*time.Hour), grant("acme/widgets", "issue.create", time.Hour), grant("acme/widgets", "pr.merge", time.Hour)} {
		if err := c.AddTimed(g, now); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "hallpass.toml")
	if err := c.Write(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// The later grant shortened the first, and the one that had ended is gone.
	if len(got.Timed) != 2 || got.Timed[1].Allow[0] != "pr.merge" || got.Timed[1].Expires.Sub(now) > time.Hour+time.Second {
		t.Errorf("read back %v", got.Timed)
	}
	if !got.RemoveTimed("", "ACME/widgets", []Grant{"pr.merge"}) || len(got.Timed) != 1 {
		t.Errorf("after revoking pr.merge: %v", got.Timed)
	}
	if got.RemoveTimed("ci", "acme/widgets", nil) || !got.RemoveTimed("", "acme/widgets", nil) || len(got.Timed) != 0 {
		t.Errorf("after revoking the rest: %v", got.Timed)
	}
}

func TestTimedGrantNeedsAnEnd(t *testing.T) {
	t.Parallel()
	c := &Config{Repos: []Repo{{Match: "acme/widgets"}}, Timed: []TimedGrant{{Repo: "acme/widgets", Allow: []Grant{"pr.merge"}}}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "expires is missing") {
		t.Errorf("got %v", err)
	}
}

// Setting the machine's clock back doesn't bring back a grant that ended.
func TestTimedGrantDoesntComeBack(t *testing.T) {
	t.Parallel()
	c := &Config{
		Repos: []Repo{{Match: "acme/widgets"}},
		Timed: []TimedGrant{{Repo: "acme/widgets", Allow: []Grant{"pr.merge"}, Expires: time.Now().Add(20 * time.Millisecond)}},
	}
	s := c.Snapshot()
	time.Sleep(40 * time.Millisecond)
	// The wall clock now reads an hour before the grant ends, and the one
	// that runs forward says it's over.
	for _, all := range s.timed {
		for i := range all {
			all[i].grant.Expires = all[i].grant.Expires.Add(time.Hour)
		}
	}
	if rule, _ := s.Allowed(widgets); rule.Ops.Has(op.PRMerge) || len(s.Timed()) != 0 {
		t.Error("the grant came back")
	}
}

// Listing a repo again doesn't bring back a grant from before it was removed.
func TestDropUnlisted(t *testing.T) {
	t.Parallel()
	end := time.Now().Add(time.Hour)
	c := &Config{
		Repos:    []Repo{{Match: "acme/*"}},
		Profiles: []Profile{{Name: "ci", UIDs: []uint32{2001}}},
		Timed: []TimedGrant{
			{Repo: "acme/widgets", Allow: []Grant{"pr.merge"}, Expires: end},
			{Repo: "other/site", Allow: []Grant{"pr.merge"}, Expires: end},
			{Profile: "ci", Repo: "acme/widgets", Allow: []Grant{"pr.merge"}, Expires: end},
		},
	}
	if err := c.DropUnlisted(""); err != nil {
		t.Fatal(err)
	}
	if len(c.Timed) != 2 || c.Timed[0].Repo != "acme/widgets" || c.Timed[1].Profile != "ci" {
		t.Errorf("top level: %v", c.Timed)
	}
	if err := c.DropUnlisted("ci"); err != nil {
		t.Fatal(err)
	}
	if len(c.Timed) != 1 || c.Timed[0].Profile != "" {
		t.Errorf("ci: %v", c.Timed)
	}
}

// Opening a route for a while must not get around a deny of the files it
// shows, though opening it in the policy does.
func TestTimedReadKeepsContentsDeny(t *testing.T) {
	t.Parallel()
	const route = "read:pulls/#/files"
	deny := []Repo{{Match: "acme/widgets", Deny: []Grant{"read:contents/secrets/**"}}}
	get := func(c *Config) error {
		_, err := apipolicy.ClassifyREST("GET", "/repos/acme/widgets/pulls/1/files", nil, c.Snapshot().Grants())
		return err
	}
	timed := &Config{Repos: deny, Timed: []TimedGrant{{Repo: "acme/widgets", Allow: []Grant{route}, Expires: time.Now().Add(time.Hour)}}}
	if get(timed) == nil {
		t.Error("a temporary grant got around a contents deny")
	}
	chosen := &Config{Repos: []Repo{{Match: "acme/widgets", Deny: deny[0].Deny, Allow: []Grant{route}}}}
	if err := get(chosen); err != nil {
		t.Errorf("the policy's own choice: %v", err)
	}
}
