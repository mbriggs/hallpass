package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mbriggs/hallpass/internal/apipolicy"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/op"
)

// MaxGrantTime is the longest grant that hallpass grant gives. Something
// agents need for longer belongs in the policy, where policy show lists it.
const MaxGrantTime = 7 * 24 * time.Hour

// TimedGrant allows operations and reads in one repo until a set time. It adds
// to the defaults, before any list the user wrote, so a deny anywhere in the
// policy still holds. It doesn't add a repo to the allowlist.
type TimedGrant struct {
	// Profile is the profile whose agents it's for, or "" for the top level.
	Profile string    `toml:"profile,omitempty"`
	Repo    string    `toml:"repo"`
	Allow   []Grant   `toml:"allow"`
	Expires time.Time `toml:"expires"`
}

func (g TimedGrant) live(now time.Time) bool { return now.Before(g.Expires) }

// from names the grant as the layer that decided something.
func (g TimedGrant) from() string {
	return "a temporary grant, until " + g.Expires.Local().Format("2006-01-02 15:04")
}

func (g TimedGrant) reads() apipolicy.ReadLayer {
	l := readLayer(g.from(), g.Allow, nil)
	l.Temporary = true
	return l
}

func (g TimedGrant) String() string {
	return g.Repo + " " + strings.Join(names(g.Allow), " ") + " until " + g.Expires.Local().Format("2006-01-02 15:04")
}

func names(grants []Grant) []string {
	out := make([]string, len(grants))
	for i, g := range grants {
		out[i] = string(g)
	}
	return out
}

// timed returns the live temporary grants for c's own profile in repo.
func (c *Config) timed(repo gitref.Repo, now time.Time) []TimedGrant {
	var out []TimedGrant
	for _, g := range c.Timed {
		if g.Profile == c.profile && strings.EqualFold(g.Repo, repo.String()) && g.live(now) {
			out = append(out, g)
		}
	}
	return out
}

// AddTimed records g, replacing what it names in earlier grants for the same
// repo, so a later grant can shorten one. It refuses a grant that would change
// nothing.
func (c *Config) AddTimed(g TimedGrant, now time.Time) error {
	if err := c.checkTimed(g); err != nil {
		return err
	}
	if d := g.Expires.Sub(now); d < time.Minute-time.Second || d > MaxGrantTime {
		return fmt.Errorf("a temporary grant lasts from a minute to %d days. For longer, change the policy", int(MaxGrantTime.Hours()/24))
	}
	scoped := c
	if g.Profile != "" {
		var err error
		if scoped, err = c.ForProfile(g.Profile); err != nil {
			return err
		}
	}
	repo, err := gitref.ParseRepo(g.Repo)
	if err != nil {
		return err
	}
	rule, listed := scoped.Allowed(repo)
	if !listed {
		return fmt.Errorf("%s isn't in the allowlist, and a temporary grant doesn't add it", g.Repo)
	}
	wild, exact := scoped.entries(repo)
	for _, x := range g.Allow {
		if o, ok := x.Op(); ok {
			if !rule.Write {
				return fmt.Errorf("agents may only read %s, so %s would allow nothing", g.Repo, o)
			}
			for _, d := range scoped.decide(wild, exact, nil) {
				if d.Op == o && d.From != "default" {
					return fmt.Errorf("the policy already sets %s in %s (%s), and a temporary grant doesn't change that", o, g.Repo, d.From)
				}
				if d.Op == o && d.On {
					info, _ := op.Lookup(string(o))
					return fmt.Errorf("agents may already %s in %s", info.Does, g.Repo)
				}
			}
			continue
		}
		p, _ := x.Read()
		for _, l := range scoped.readLayers(wild, exact) {
			if slices.Contains(l.Deny, p) {
				return fmt.Errorf("the policy for %s denies %s, and a temporary grant doesn't change that", l.From, x)
			}
		}
	}
	c.RemoveTimed(g.Profile, g.Repo, g.Allow)
	c.Timed = append(c.Timed, g)
	return nil
}

// RemoveTimed takes allow out of the temporary grants for repo, or every one
// when allow is empty, and reports whether there was any.
func (c *Config) RemoveTimed(profile, repo string, allow []Grant) bool {
	found := false
	var kept []TimedGrant
	for _, g := range c.Timed {
		if g.Profile == profile && strings.EqualFold(g.Repo, repo) {
			left := slices.DeleteFunc(slices.Clone(g.Allow), func(x Grant) bool { return len(allow) == 0 || slices.Contains(allow, x) })
			found = found || len(left) < len(g.Allow)
			g.Allow = left
		}
		if len(g.Allow) > 0 {
			kept = append(kept, g)
		}
	}
	c.Timed = kept
	return found
}

// DropUnlisted removes the temporary grants of profile whose repo is no longer
// in its allowlist, so that listing the repo again doesn't bring them back.
func (c *Config) DropUnlisted(profile string) error {
	scoped := c
	if profile != "" {
		var err error
		if scoped, err = c.ForProfile(profile); err != nil {
			return err
		}
	}
	c.Timed = slices.DeleteFunc(c.Timed, func(g TimedGrant) bool {
		repo, err := gitref.ParseRepo(g.Repo)
		if err != nil || g.Profile != profile {
			return false
		}
		_, listed := scoped.Allowed(repo)
		return !listed
	})
	return nil
}

// LiveTimed lists the temporary grants that haven't expired, for every
// profile.
func (c *Config) LiveTimed(now time.Time) []TimedGrant {
	return slices.DeleteFunc(slices.Clone(c.Timed), func(g TimedGrant) bool { return !g.live(now) })
}

func (c *Config) checkTimed(g TimedGrant) error {
	repo, err := gitref.ParseRepo(g.Repo)
	if err != nil {
		return fmt.Errorf("grant: %w", err)
	}
	if g.Profile != "" {
		if _, err := c.FindProfile(g.Profile); err != nil {
			return fmt.Errorf("grant for %s: %w", repo, err)
		}
	}
	if len(g.Allow) == 0 {
		return fmt.Errorf("grant for %s: allow is empty", repo)
	}
	// Without a time it would last for good, which policy allow is for.
	if g.Expires.IsZero() {
		return fmt.Errorf("grant for %s: expires is missing", repo)
	}
	for _, x := range g.Allow {
		if err := x.Check(); err != nil {
			return fmt.Errorf("grant for %s: %w", repo, err)
		}
		if _, ok := x.Field(); ok {
			return fmt.Errorf("grant for %s: %s applies to every repo, so it can't go in a grant for one", repo, x)
		}
	}
	return nil
}

func (c *Config) validateTimed() error {
	var errs []error
	for _, g := range c.Timed {
		errs = append(errs, c.checkTimed(g))
	}
	return errors.Join(errs...)
}

// compiledGrant is a temporary grant as the servers check it.
type compiledGrant struct {
	grant TimedGrant
	// until is when the grant ends by the clock that only runs forward. The
	// wall clock can be set back, which mustn't bring a grant back.
	until time.Time
	ops   op.Set
	reads apipolicy.ReadLayer
}

// live reports whether g holds at now, by both clocks. The forward one can
// stop while the machine sleeps.
func (g compiledGrant) live(now time.Time) bool {
	return now.Before(g.until) && g.grant.live(now)
}

func compileTimed(c *Config) map[string][]compiledGrant {
	start := time.Now()
	out := map[string][]compiledGrant{}
	for _, g := range c.Timed {
		repo, err := gitref.ParseRepo(g.Repo)
		if err != nil || g.Profile != c.profile {
			continue
		}
		cg := compiledGrant{grant: g, until: start.Add(g.Expires.Sub(start)), reads: g.reads()}
		for _, x := range g.Allow {
			if o, ok := x.Op(); ok {
				cg.ops = cg.ops.With(o)
			}
		}
		out[repo.Key()] = append(out[repo.Key()], cg)
	}
	return out
}

// liveTimed returns the temporary grants in force in repo now. Servers ask on
// every request, so one ends on time without a restart.
func (s *Snapshot) liveTimed(repo gitref.Repo) []compiledGrant {
	all := s.timed[repo.Key()]
	if len(all) == 0 {
		return nil
	}
	now := s.now()
	return slices.DeleteFunc(slices.Clone(all), func(g compiledGrant) bool { return !g.live(now) })
}

// Timed describes the temporary grants in force.
func (s *Snapshot) Timed() []string {
	var out []string
	now := s.now()
	for _, all := range s.timed {
		for _, g := range all {
			if g.live(now) {
				out = append(out, g.grant.String())
			}
		}
	}
	slices.Sort(out)
	return out
}
