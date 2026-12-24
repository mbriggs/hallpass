package main

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/gitpolicy"
	"github.com/mbriggs/hallpass/internal/op"
)

// configView is what hallpass config prints: the config and what it comes to,
// so that a program showing it needs no policy logic of its own.
type configView struct {
	Version int `json:"version"`
	// Revision is what a plan made from this names as its base.
	Revision          string           `json:"revision"`
	Operations        []operationView  `json:"operations"`
	ProtectedBranches []string         `json:"protected_branches"`
	BuiltInPaths      []string         `json:"built_in_paths"`
	Collections       []collectionView `json:"collections"`
	// Policies are the top level's, named "", and each profile's.
	Policies []policyView `json:"policies"`
	Grants   []grantView  `json:"grants"`
	// Evaluated is when the effects held. Temporary grants change them.
	Evaluated time.Time `json:"evaluated"`
}

type operationView struct {
	Name    op.Op  `json:"name"`
	Default bool   `json:"default"`
	Does    string `json:"does"`
	Harm    string `json:"harm"`
}

type collectionView struct {
	config.Collection
	UsedBy []config.Use `json:"used_by"`
}

type policyView struct {
	Profile        string         `json:"profile"`
	UIDs           []uint32       `json:"uids"`
	Signing        bool           `json:"signing"`
	AWS            []string       `json:"aws"`
	Allow          []config.Grant `json:"allow"`
	Deny           []config.Grant `json:"deny"`
	ProtectedPaths []string       `json:"protected_paths"`
	// Branches are the protected branches that apply, by what sets them.
	Branches []branchView `json:"branches"`
	Repos    []repoView   `json:"repos"`
}

type branchView struct {
	From     string   `json:"from"`
	Patterns []string `json:"patterns"`
}

// repoView is one entry, or a repo that only OWNER/* covers and where something
// else differs: a temporary grant, or the top level's protected paths.
type repoView struct {
	Match string `json:"match"`
	// CoveredBy is the OWNER/* entry, for a repo with no entry of its own.
	CoveredBy      string         `json:"covered_by"`
	Write          bool           `json:"write"`
	Collections    []string       `json:"collections"`
	Allow          []config.Grant `json:"allow"`
	Deny           []config.Grant `json:"deny"`
	ProtectedPaths []string       `json:"protected_paths"`
	// The rest is what applies there now, from every layer.
	Operations []decisionView `json:"operations"`
	Reads      []listView     `json:"reads"`
	Paths      []listView     `json:"paths"`
}

type decisionView struct {
	Name op.Op  `json:"name"`
	On   bool   `json:"on"`
	From string `json:"from"`
}

type listView struct {
	From  string   `json:"from"`
	Allow []string `json:"allow,omitempty"`
	Deny  []string `json:"deny,omitempty"`
	Paths []string `json:"paths,omitempty"`
}

type grantView struct {
	Profile string         `json:"profile"`
	Repo    string         `json:"repo"`
	Allow   []config.Grant `json:"allow"`
	Expires time.Time      `json:"expires"`
}

func configCmd(args []string) error {
	if len(args) > 0 {
		return errors.New("usage: hallpass config")
	}
	cfg, err := config.Load(config.Path)
	if err != nil {
		return err
	}
	v, err := viewConfig(cfg)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func viewConfig(cfg *config.Config) (*configView, error) {
	v := &configView{
		Version: 1, Evaluated: time.Now(), Revision: cfg.Revision(), ProtectedBranches: list(cfg.ProtectedBranches), BuiltInPaths: gitpolicy.GuardedPaths(),
		Operations: []operationView{}, Collections: []collectionView{}, Grants: []grantView{},
	}
	for _, i := range op.All {
		v.Operations = append(v.Operations, operationView{i.Op, i.On, i.Does, i.Harm})
	}
	for _, x := range cfg.Collections {
		x.Allow, x.Deny, x.ProtectedPaths = list(x.Allow), list(x.Deny), list(x.ProtectedPaths)
		v.Collections = append(v.Collections, collectionView{x, list(cfg.UsesOf(x.Name))})
	}
	for _, g := range cfg.LiveTimed(v.Evaluated) {
		v.Grants = append(v.Grants, grantView{g.Profile, g.Repo, g.Allow, g.Expires})
	}

	aws := make([]string, 0, len(cfg.AWS))
	for _, a := range cfg.AWS {
		aws = append(aws, a.Name)
	}
	top := policyView{UIDs: list(cfg.UIDs), Signing: cfg.Signing != nil, AWS: aws}
	top.fill(cfg, cfg, cfg, v.Evaluated)
	v.Policies = []policyView{top}
	for _, p := range cfg.Profiles {
		written, err := cfg.Rules(p.Name)
		if err != nil {
			return nil, err
		}
		served, err := cfg.ForProfile(p.Name)
		if err != nil {
			return nil, err
		}
		pv := policyView{Profile: p.Name, UIDs: list(p.UIDs), Signing: p.Signing && cfg.Signing != nil, AWS: list(p.AWS)}
		pv.fill(cfg, written, served, v.Evaluated)
		v.Policies = append(v.Policies, pv)
	}
	return v, nil
}

// fill adds the lists as written, and for each entry what served, the config
// the broker uses, comes to. top is the whole config.
func (v *policyView) fill(top, written, served *config.Config, now time.Time) {
	v.Allow, v.Deny, v.ProtectedPaths = list(written.Allow), list(written.Deny), list(written.ProtectedPaths)
	v.Branches = []branchView{}
	if len(top.ProtectedBranches) > 0 {
		v.Branches = append(v.Branches, branchView{"global", top.ProtectedBranches})
	}
	if v.Profile != "" && len(written.ProtectedBranches) > 0 {
		v.Branches = append(v.Branches, branchView{"profile " + v.Profile, written.ProtectedBranches})
	}
	v.Repos = []repoView{}
	for _, r := range written.Repos {
		v.Repos = append(v.Repos, viewRepo(r, "", served.EffectOf(r.Match, now)))
	}
	var others []string
	for _, r := range top.Repos {
		others = append(others, r.Match)
	}
	for _, g := range top.LiveTimed(now) {
		if g.Profile == v.Profile {
			others = append(others, g.Repo)
		}
	}
	for _, match := range others {
		w := entry(written, wildcard(match))
		shown := slices.ContainsFunc(v.Repos, func(r repoView) bool { return strings.EqualFold(r.Match, match) })
		if w >= 0 && !shown {
			v.Repos = append(v.Repos, viewRepo(config.Repo{Match: match}, written.Repos[w].Match, served.EffectOf(match, now)))
		}
	}
}

func viewRepo(r config.Repo, coveredBy string, e config.Effect) repoView {
	v := repoView{
		Match: r.Match, CoveredBy: coveredBy, Write: e.Write, Collections: list(r.Collections),
		Allow: list(r.Allow), Deny: list(r.Deny), ProtectedPaths: list(r.ProtectedPaths),
		Operations: []decisionView{}, Reads: []listView{}, Paths: []listView{},
	}
	for _, d := range e.Ops {
		if d.On && !e.May(d.Op) {
			d.On, d.From = false, "read-only access"
		}
		v.Operations = append(v.Operations, decisionView{d.Op, d.On, d.From})
	}
	for _, l := range e.Reads {
		if len(l.Allow)+len(l.Deny) > 0 {
			v.Reads = append(v.Reads, listView{From: l.From, Allow: l.Allow, Deny: l.Deny})
		}
	}
	for _, l := range e.Paths {
		v.Paths = append(v.Paths, listView{From: l.From, Paths: l.Paths})
	}
	return v
}

// list is s, or an empty list for nil, which JSON would print as null.
func list[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
