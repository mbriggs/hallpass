package config

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/mbriggs/hallpass/internal/apipolicy"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/op"
)

// Snapshot is an immutable, pre-indexed view of a Config for runtime servers.
// Neither mutations to the source Config nor mutations to values returned by
// Snapshot accessors affect its policy decisions.
type Snapshot struct {
	profile string
	timed   map[string][]compiledGrant
	now     func() time.Time
	// base is the top level, for a profile's snapshot.
	base              *Snapshot
	uids              []uint32
	protectedBranches []string
	api               string
	stsURL            string

	token   *Token
	ssh     *Key
	signing *Key
	allow   []Grant
	deny    []Grant
	repos   []Repo
	aws     []AWSProfile
	awsByID map[string]AWSProfile

	globalPaths []string
	globalAnon  bool
	globalReads []apipolicy.ReadLayer
	fields      map[string]bool
	exact       map[string]*compiledRepo
	wild        map[string]*compiledRepo
}

type compiledRepo struct {
	rule Rule
	// denied are the operations the user's lists turn off, which a
	// temporary grant can't turn on.
	denied op.Set
	anon   bool
	reads  []apipolicy.ReadLayer
}

// Snapshot compiles c into an immutable runtime policy snapshot.
func (c *Config) Snapshot() *Snapshot {
	if c == nil {
		c = &Config{}
	}
	s := &Snapshot{
		profile:           c.profile,
		timed:             compileTimed(c),
		now:               time.Now,
		uids:              slices.Clone(c.UIDs),
		protectedBranches: slices.Clone(c.ProtectedBranches),
		api:               c.API(),
		stsURL:            strings.TrimRight(c.STSURL, "/"),
		allow:             slices.Clone(c.Allow),
		deny:              slices.Clone(c.Deny),
		repos:             cloneRepos(c.Repos),
		aws:               slices.Clone(c.AWS),
		awsByID:           make(map[string]AWSProfile, len(c.AWS)),
		exact:             map[string]*compiledRepo{},
		wild:              map[string]*compiledRepo{},
	}
	if c.base != nil {
		s.base = c.base.Snapshot()
	}
	for _, p := range s.aws {
		s.awsByID[p.Name] = p
	}
	if c.Token != nil {
		t := *c.Token
		s.token = &t
	}
	if c.SSH != nil {
		k := *c.SSH
		s.ssh = &k
	}
	if c.Signing != nil {
		k := *c.Signing
		s.signing = &k
	}

	globalOps := opsFromDecisions(c.decide(nil, nil, nil))
	s.globalAnon = globalOps.Has(op.Anonymous)
	globalRead := readLayer("global", s.allow, s.deny)
	s.globalReads = []apipolicy.ReadLayer{globalRead}
	globalPaths := slices.Clone(c.ProtectedPaths)
	s.globalPaths = globalPaths

	wildRaw := map[string]*Repo{}
	exactRaw := map[string]*Repo{}
	for i := range s.repos {
		e := &s.repos[i]
		owner, name, ok := strings.Cut(e.Match, "/")
		if !ok {
			continue
		}
		if name == "*" {
			wildRaw[strings.ToLower(owner)] = e
		} else {
			exactRaw[strings.ToLower(owner+"/"+name)] = e
		}
	}

	for owner, w := range wildRaw {
		ds := c.decide(w, nil, nil)
		ops := opsFromDecisions(ds)
		paths := concatStrings(globalPaths, w.ProtectedPaths)
		s.wild[owner] = &compiledRepo{
			rule:   Rule{Write: w.Access != "read", Ops: ops, Paths: paths},
			denied: deniedBy(ds),
			anon:   ops.Has(op.Anonymous),
			reads:  []apipolicy.ReadLayer{globalRead, readLayer(w.Match, w.Allow, w.Deny)},
		}
	}

	for key, ex := range exactRaw {
		owner, _, _ := strings.Cut(key, "/")
		w := wildRaw[owner]
		ds := c.decide(w, ex, nil)
		ops := opsFromDecisions(ds)
		reads := []apipolicy.ReadLayer{globalRead}
		paths := globalPaths
		if w != nil {
			reads = append(reads, readLayer(w.Match, w.Allow, w.Deny))
			paths = concatStrings(paths, w.ProtectedPaths)
		}
		reads = append(reads, readLayer(ex.Match, ex.Allow, ex.Deny))
		paths = concatStrings(paths, ex.ProtectedPaths)
		s.exact[key] = &compiledRepo{
			rule:   Rule{Write: ex.Access != "read", Ops: ops, Paths: paths},
			denied: deniedBy(ds),
			anon:   ops.Has(op.Anonymous),
			reads:  reads,
		}
	}

	s.fields = compileFields(s.allow, s.deny)
	return s
}

func (s *Snapshot) entry(repo gitref.Repo) *compiledRepo {
	if e, ok := s.exact[repo.Key()]; ok {
		return e
	}
	return s.wild[strings.ToLower(repo.Owner)]
}

// Allowed returns the rule for repo now, with any temporary grant in force, or
// false when unlisted.
func (s *Snapshot) Allowed(repo gitref.Repo) (Rule, bool) {
	e := s.entry(repo)
	if e == nil {
		return Rule{}, false
	}
	ops := e.rule.Ops
	for _, g := range s.liveTimed(repo) {
		ops |= g.ops &^ e.denied
	}
	return Rule{
		Write: e.rule.Write,
		Ops:   ops,
		Paths: append(s.basePaths(repo), e.rule.Paths...),
	}, true
}

// basePaths are the top level's protected paths in repo, for a profile.
func (s *Snapshot) basePaths(repo gitref.Repo) []string {
	if s.base == nil {
		return nil
	}
	if e := s.base.entry(repo); e != nil {
		return slices.Clone(e.rule.Paths)
	}
	return slices.Clone(s.base.globalPaths)
}

// Anonymous reports whether anonymous reads/fetches are allowed for repo
// (or globally when repo is nil).
func (s *Snapshot) Anonymous(repo *gitref.Repo) bool {
	if repo != nil {
		if e := s.entry(*repo); e != nil {
			return e.anon
		}
	}
	return s.globalAnon
}

// Grants returns a defensive copy of the field: and read: grants for API classifiers.
func (s *Snapshot) Grants() *apipolicy.Grants {
	return &apipolicy.Grants{
		Fields: maps.Clone(s.fields),
		Reads: func(repo gitref.Repo) []apipolicy.ReadLayer {
			if e := s.entry(repo); e != nil {
				var timed []apipolicy.ReadLayer
				for _, g := range s.liveTimed(repo) {
					timed = append(timed, g.reads)
				}
				return cloneReadLayers(append(timed, e.reads...))
			}
			return cloneReadLayers(s.globalReads)
		},
	}
}

// API returns the GitHub API base URL with any trailing slash removed.
func (s *Snapshot) API() string { return s.api }

// UIDs returns a copy of the permitted local UIDs.
func (s *Snapshot) UIDs() []uint32 { return slices.Clone(s.uids) }

// ProtectedBranches returns a copy of the globally protected branch patterns.
func (s *Snapshot) ProtectedBranches() []string { return slices.Clone(s.protectedBranches) }

// TokenLogin returns the configured token's GitHub login, or "".
func (s *Snapshot) TokenLogin() string {
	if s.token == nil {
		return ""
	}
	return s.token.Login
}

// Token returns a copy of the token metadata, or nil if unconfigured.
func (s *Snapshot) Token() *Token {
	if s.token == nil {
		return nil
	}
	t := *s.token
	return &t
}

// SSH returns a copy of the SSH key metadata, or nil if unconfigured.
func (s *Snapshot) SSH() *Key {
	if s.ssh == nil {
		return nil
	}
	k := *s.ssh
	return &k
}

// Signing returns a copy of the signing key metadata, or nil if unconfigured.
func (s *Snapshot) Signing() *Key {
	if s.signing == nil {
		return nil
	}
	k := *s.signing
	return &k
}

// Allow returns a copy of the global allow grants.
func (s *Snapshot) Allow() []Grant { return slices.Clone(s.allow) }

// Deny returns a copy of the global deny grants.
func (s *Snapshot) Deny() []Grant { return slices.Clone(s.deny) }

// Repos returns a deep copy of the allowlist entries.
func (s *Snapshot) Repos() []Repo { return cloneRepos(s.repos) }

// AWSProfiles returns a copy of the configured AWS STS profiles.
func (s *Snapshot) AWSProfiles() []AWSProfile { return slices.Clone(s.aws) }

// AWSProfile looks up a configured AWS STS profile by name.
func (s *Snapshot) AWSProfile(name string) (AWSProfile, bool) {
	p, ok := s.awsByID[name]
	return p, ok
}

// STSURL returns the configured test STS endpoint override, or "".
func (s *Snapshot) STSURL() string { return s.stsURL }

func opsFromDecisions(ds []Decision) op.Set {
	var ops op.Set
	for _, d := range ds {
		if d.On {
			ops = ops.With(d.Op)
		}
	}
	return ops
}

// deniedBy is the operations a list the user wrote turns off.
func deniedBy(ds []Decision) op.Set {
	var ops op.Set
	for _, d := range ds {
		if !d.On && d.From != "default" {
			ops = ops.With(d.Op)
		}
	}
	return ops
}

func cloneReadLayers(layers []apipolicy.ReadLayer) []apipolicy.ReadLayer {
	out := make([]apipolicy.ReadLayer, len(layers))
	for i, l := range layers {
		out[i] = apipolicy.ReadLayer{
			From:      l.From,
			Allow:     slices.Clone(l.Allow),
			Deny:      slices.Clone(l.Deny),
			Temporary: l.Temporary,
		}
	}
	return out
}

func cloneRepos(repos []Repo) []Repo {
	if len(repos) == 0 {
		return nil
	}
	out := make([]Repo, len(repos))
	for i, r := range repos {
		out[i] = Repo{
			Match:          r.Match,
			Access:         r.Access,
			Allow:          slices.Clone(r.Allow),
			Deny:           slices.Clone(r.Deny),
			ProtectedPaths: slices.Clone(r.ProtectedPaths),
		}
	}
	return out
}

func concatStrings(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make([]string, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	return out
}
