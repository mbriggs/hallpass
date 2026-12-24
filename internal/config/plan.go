package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/mbriggs/hallpass/internal/gitref"
)

// MaxPlan bounds a plan's size.
const MaxPlan = 1 << 20

// PlanVersion is the version of the plan format this build takes.
const PlanVersion = 1

// Plan is an edit to collections and to which entries use them, made by a
// program the user drives, like the Mac app. It can say nothing else: a plan
// that could change uids, credentials, or endpoints would be worth forging.
type Plan struct {
	Version int `json:"version"`
	// Base is the Revision of the config the plan was made from. The user
	// reviewed the plan against that, so it doesn't apply to another.
	Base string `json:"base"`
	// Collections are created, or replaced when they exist.
	Collections []Collection `json:"collections,omitempty"`
	// Remove names collections to remove.
	Remove []string `json:"remove,omitempty"`
	// Entries say which collections a repo entry uses, all of them.
	Entries []PlanEntry `json:"entries,omitempty"`
}

// PlanEntry sets the collections of one repo entry.
type PlanEntry struct {
	Use
	Collections []string `json:"collections"`
}

// ParsePlan reads a plan, and refuses anything it doesn't know. Dropping a
// key would apply something other than what the user reviewed.
func ParsePlan(b []byte) (*Plan, error) {
	if len(b) > MaxPlan {
		return nil, errors.New("the plan is too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p Plan
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("the plan isn't valid: %w", err)
	}
	if dec.More() {
		return nil, errors.New("the plan has something after its end")
	}
	if p.Version != PlanVersion {
		return nil, fmt.Errorf("the plan is version %d, and this hallpass takes version %d", p.Version, PlanVersion)
	}
	return &p, nil
}

// ErrStale means the config changed after a plan was made.
var ErrStale = errors.New("the config changed since this plan was made. Look at it again and make a new one")

// Apply returns c as p would leave it. c doesn't change.
func (p *Plan) Apply(c *Config) (*Config, error) {
	if p.Base != c.Revision() {
		return nil, ErrStale
	}
	out := c.clone()
	for _, x := range p.Collections {
		if old, err := out.FindCollection(x.Name); err == nil {
			*old = x
		} else {
			out.Collections = append(out.Collections, x)
		}
	}
	for _, e := range p.Entries {
		if err := out.UseCollections(e.Use, e.Collections); err != nil {
			return nil, err
		}
	}
	// Last, so a plan can take a collection off its entries and remove it.
	for _, name := range p.Remove {
		if err := out.RemoveCollection(name); err != nil {
			return nil, err
		}
	}
	return out, out.Validate()
}

// UseCollections sets the collections an entry uses. A repo that only
// OWNER/* covers gets an entry of its own, with the same access.
func (c *Config) UseCollections(u Use, names []string) error {
	// The match may come from a plan, so check it before any message says it.
	// ParseRepo also takes owner/name.git, which would become an entry that
	// covers nothing.
	name := u.Match
	if owner, ok := strings.CutSuffix(name, "/*"); ok {
		name = owner + "/x"
	}
	if r, err := gitref.ParseRepo(name); err != nil || r.String() != name {
		return fmt.Errorf("not a repo or OWNER/*: %q", u.Match)
	}
	repos := &c.Repos
	if u.Profile != "" {
		p, err := c.FindProfile(u.Profile)
		if err != nil {
			return err
		}
		repos = &p.Repos
	}
	find := func(match string) int {
		return slices.IndexFunc(*repos, func(r Repo) bool { return strings.EqualFold(r.Match, match) })
	}
	i := find(u.Match)
	if i < 0 {
		owner, _, _ := strings.Cut(u.Match, "/")
		w := find(owner + "/*")
		if w < 0 {
			return fmt.Errorf("%s isn't in the allowlist, and a collection doesn't add it", u)
		}
		if len(names) == 0 {
			return nil
		}
		*repos = append(*repos, Repo{Match: u.Match, Access: (*repos)[w].Access})
		i = len(*repos) - 1
	}
	(*repos)[i].Collections = slices.Clone(names)
	return nil
}

// clone copies what a plan can change, and shares the rest.
func (c *Config) clone() *Config {
	out := *c
	out.Repos = cloneRepos(c.Repos)
	out.Collections = slices.Clone(c.Collections)
	out.Profiles = slices.Clone(c.Profiles)
	for i := range out.Profiles {
		out.Profiles[i].Repos = cloneRepos(out.Profiles[i].Repos)
	}
	return &out
}
