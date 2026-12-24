package config

import (
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/mbriggs/hallpass/internal/apipolicy"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/op"
)

// Effect is what the config comes to for one entry: what agents may do, and
// which layer decided each thing.
type Effect struct {
	// Listed is false when no entry covers the match.
	Listed bool
	Write  bool
	Ops    []Decision
	Reads  []apipolicy.ReadLayer
	Paths  []PathLayer
}

// EffectOf works out the config for match, which is "owner/name", or
// "owner/*" for the repos no exact entry covers. now decides which temporary
// grants hold. They name one repo, so "owner/*" has none.
func (c *Config) EffectOf(match string, now time.Time) Effect {
	wild, exact := c.entriesFor(match)
	best := exact
	if best == nil {
		best = wild
	}
	var timed []TimedGrant
	if repo, err := gitref.ParseRepo(match); err == nil {
		timed = c.timed(repo, now)
	}
	e := Effect{Listed: best != nil, Write: best != nil && best.Access != "read", Ops: c.decide(wild, exact, timed), Paths: c.pathLayers(match)}
	for _, t := range timed {
		e.Reads = append(e.Reads, t.reads())
	}
	e.Reads = append(e.Reads, c.readLayers(wild, exact)...)
	return e
}

// Change is how an edit to the config changes what agents may do in the repos
// of one entry.
type Change struct {
	// Profile is whose agents it's for, or "" for the top level.
	Profile string `json:"profile"`
	Match   string `json:"match"`
	// When is empty for a change that starts now and lasts. Where a temporary
	// grant makes the two differ, one Change says what holds until it ends and
	// another what holds after.
	When When `json:"when"`
	// Gains and Loses are operations.
	Gains []op.Op `json:"gains"`
	Loses []op.Op `json:"loses"`
	// ReadsAdded and ReadsRemoved are read: entries with their verdict, like
	// "allow read:environments".
	ReadsAdded   []string `json:"reads_added"`
	ReadsRemoved []string `json:"reads_removed"`
	// Protects and Unprotects are paths agents' pushes can't change.
	Protects   []string `json:"protects"`
	Unprotects []string `json:"unprotects"`
}

// When is the part of a change's life that a Change describes.
type When string

const (
	UntilGrantsEnd When = "until_grants_end"
	AfterGrantsEnd When = "after_grants_end"
)

func (c Change) empty() bool {
	return len(c.Gains)+len(c.Loses)+len(c.ReadsAdded)+len(c.ReadsRemoved)+len(c.Protects)+len(c.Unprotects) == 0
}

// Diff lists how what agents may do differs between two configs, for every
// entry in every profile that either has, and every repo with a temporary
// grant. builtIn are the paths that no push may change whatever the config says.
func Diff(before, after *Config, builtIn []string) ([]Change, error) {
	now := time.Now() // one time for both, so a grant can't end between them
	names := []string{""}
	for _, c := range []*Config{before, after} {
		for _, p := range c.Profiles {
			if !slices.Contains(names, p.Name) {
				names = append(names, p.Name)
			}
		}
	}
	var out []Change
	for _, name := range names {
		old, err := before.scoped(name)
		if err != nil {
			return nil, err
		}
		is, err := after.scoped(name)
		if err != nil {
			return nil, err
		}
		// A profile's repos also get the top level's protected paths.
		for _, m := range matches(name, now, old, is, before, after) {
			out = append(out, diffEntry(old, is, name, m, now, builtIn)...)
		}
	}
	return out, nil
}

// scoped is the config for a profile, "" for the top level, or an empty one
// for a profile there isn't.
func (c *Config) scoped(name string) (*Config, error) {
	if name == "" {
		return c, nil
	}
	if _, err := c.FindProfile(name); err != nil {
		return &Config{}, nil //nolint:nilerr // a profile only one side has allows nothing on the other
	}
	return c.ForProfile(name)
}

// matches lists the entries of every config and the repos that profile's
// temporary grants name, each once, in order.
func matches(profile string, now time.Time, cs ...*Config) []string {
	var out []string
	seen := map[string]bool{}
	add := func(match string) {
		if key := strings.ToLower(match); !seen[key] {
			seen[key] = true
			out = append(out, match)
		}
	}
	for _, c := range cs {
		for _, r := range c.Repos {
			add(r.Match)
		}
		for _, g := range c.LiveTimed(now) {
			if g.Profile == profile {
				add(g.Repo)
			}
		}
	}
	return out
}

func diffEntry(before, after *Config, profile, match string, now time.Time, builtIn []string) []Change {
	compare := func(before, after *Config, when When) Change {
		ch := diffEffects(before.EffectOf(match, now), after.EffectOf(match, now), builtIn)
		ch.Profile, ch.Match, ch.When = profile, match, when
		return ch
	}
	current := compare(before, after, "")
	lasting := compare(before.withoutTimed(), after.withoutTimed(), "")
	all := []Change{current}
	if !reflect.DeepEqual(current, lasting) {
		current.When, lasting.When = UntilGrantsEnd, AfterGrantsEnd
		all = []Change{current, lasting}
	}
	return slices.DeleteFunc(all, Change.empty)
}

func diffEffects(old, is Effect, builtIn []string) Change {
	ch := Change{
		Gains: []op.Op{}, Loses: []op.Op{}, ReadsAdded: []string{}, ReadsRemoved: []string{},
		Protects: []string{}, Unprotects: []string{},
	}
	if !old.Listed && !is.Listed {
		return ch
	}
	for _, info := range op.All {
		switch was, may := old.May(info.Op), is.May(info.Op); {
		case may && !was:
			ch.Gains = append(ch.Gains, info.Op)
		case was && !may:
			ch.Loses = append(ch.Loses, info.Op)
		}
	}
	ch.ReadsAdded, ch.ReadsRemoved = compare(old.reads(), is.reads())
	ch.ReadsAdded = append(ch.ReadsAdded, overtakes(old.reads(), is.reads())...)
	was, paths := old.paths(), is.paths()
	ch.Protects = uncovered(paths, slices.Concat(builtIn, was))
	ch.Unprotects = uncovered(was, slices.Concat(builtIn, paths))
	return ch
}

// May reports whether agents may do o. A read-only repo refuses every write,
// whatever its operations say.
func (e Effect) May(o op.Op) bool {
	if !e.Listed || (!e.Write && o != op.Anonymous) {
		return false
	}
	return slices.ContainsFunc(e.Ops, func(d Decision) bool { return d.Op == o && d.On })
}

// reads lists the read: entries that apply, like "allow read:deployments/#",
// ordered so that a later one wins where two overlap. An entry that a later
// layer repeats or reverses counts once, where the later layer has it.
func (e Effect) reads() []string {
	var out []string
	put := func(verdict, p string) {
		out = slices.DeleteFunc(out, func(s string) bool { return s == "allow read:"+p || s == "deny read:"+p })
		out = append(out, verdict+" read:"+p)
	}
	for _, l := range e.Reads {
		for _, p := range l.Allow {
			put("allow", p)
		}
		for _, p := range l.Deny {
			put("deny", p)
		}
	}
	return out
}

// overtakes lists the read: entries in after that now win over one they lost
// to in before. Two patterns can cover the same route, so which comes last
// matters even when the same entries apply.
func overtakes(before, after []string) []string {
	var out []string
	for i, s := range after {
		was := slices.Index(before, s)
		if was < 0 {
			continue
		}
		for _, lost := range after[:i] {
			if verdict(lost) != verdict(s) && slices.Index(before, lost) > was {
				out = append(out, s+", now over "+lost)
			}
		}
	}
	return out
}

func verdict(read string) string {
	v, _, _ := strings.Cut(read, " ")
	return v
}

// paths lists what agents' pushes can't change, or nothing for a repo they
// can't push to.
func (e Effect) paths() []string {
	if !e.Write {
		return nil
	}
	var out []string
	for _, l := range e.Paths {
		out = append(out, l.Paths...)
	}
	return out
}

// uncovered lists the paths that by doesn't protect, itself or through a
// directory that holds it.
func uncovered(paths, by []string) []string {
	out := []string{}
	for _, p := range paths {
		covered := slices.ContainsFunc(by, func(b string) bool {
			p, b := strings.ToLower(p), strings.ToLower(b)
			return p == b || strings.HasPrefix(p, b+"/")
		})
		if !covered && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func compare(before, after []string) (added, removed []string) {
	added, removed = []string{}, []string{} // JSON lists, not null
	for _, s := range after {
		if !slices.Contains(before, s) {
			added = append(added, s)
		}
	}
	for _, s := range before {
		if !slices.Contains(after, s) {
			removed = append(removed, s)
		}
	}
	return added, removed
}

// withoutTimed is c once its temporary grants end.
func (c *Config) withoutTimed() *Config {
	out := *c
	out.Timed = nil
	return &out
}
