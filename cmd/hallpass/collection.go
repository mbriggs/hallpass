package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/system"
)

const collectionUsage = `usage:
  hallpass collection list
  sudo hallpass collection add|remove NAME
  sudo hallpass collection allow|deny|reset NAME OP...
  sudo hallpass collection protect|unprotect NAME PATH...
  sudo hallpass [--profile NAME] collection use|drop NAME OWNER/REPO|OWNER/*...

A collection is a policy that many repos can use. Changing it changes every
repo that uses it, so each command shows what changes where, and asks first.
OP is what policy allow takes, apart from field: names.`

func collectionCmd(profile string, args []string) error {
	if len(args) == 1 && args[0] == "list" && profile == "" {
		cfg, err := config.Load(config.Path)
		if err != nil {
			return err
		}
		if len(cfg.Collections) == 0 {
			fmt.Println("No collections.")
		}
		printCollections(os.Stdout, cfg)
		return nil
	}
	if err := checkCollectionArgs(profile, args); err != nil {
		return err
	}
	if err := system.RequireRoot("collection " + args[0]); err != nil {
		return err
	}
	cfg, err := config.Load(config.Path)
	if err != nil {
		return err
	}
	plan, err := collectionPlan(cfg, profile, args[0], args[1], args[2:])
	if err != nil {
		return err
	}
	return applyPlan(cfg, plan)
}

func checkCollectionArgs(profile string, args []string) error {
	if len(args) < 2 {
		return errors.New(collectionUsage)
	}
	onRepos := args[0] == "use" || args[0] == "drop"
	if profile != "" && !onRepos {
		return errors.New("every profile shares the same collections; only collection use and drop take --profile")
	}
	switch args[0] {
	case "add", "remove":
		if len(args) == 2 {
			return nil
		}
	case "allow", "deny", "reset", "protect", "unprotect", "use", "drop":
		if len(args) > 2 {
			return nil
		}
	}
	return errors.New(collectionUsage)
}

// collectionPlan is the plan that one collection command makes.
func collectionPlan(cfg *config.Config, profile, verb, name string, args []string) (*config.Plan, error) {
	plan := &config.Plan{Version: config.PlanVersion, Base: cfg.Revision()}
	old, err := cfg.FindCollection(name)
	if verb == "add" {
		if err == nil {
			return nil, fmt.Errorf("there is already a collection named %s", name)
		}
		plan.Collections = []config.Collection{{Name: name}}
		return plan, nil
	}
	if err != nil {
		return nil, err
	}
	switch verb {
	case "remove":
		plan.Remove = []string{name}
		return plan, nil
	case "use", "drop":
		plan.Entries, err = collectionEntries(cfg, profile, verb, name, args)
		return plan, err
	}

	x := config.Collection{
		Name: name, Allow: slices.Clone(old.Allow), Deny: slices.Clone(old.Deny), ProtectedPaths: slices.Clone(old.ProtectedPaths),
	}
	for _, a := range args {
		g := config.Grant(a)
		switch verb {
		case "protect", "unprotect":
			x.ProtectedPaths = without(x.ProtectedPaths, a)
		default:
			if err := g.Check(); err != nil {
				return nil, err
			}
			x.Allow, x.Deny = without(x.Allow, g), without(x.Deny, g)
		}
		switch verb {
		case "allow":
			x.Allow = append(x.Allow, g)
		case "deny":
			x.Deny = append(x.Deny, g)
		case "protect":
			x.ProtectedPaths = append(x.ProtectedPaths, a)
		}
	}
	plan.Collections = []config.Collection{x}
	return plan, nil
}

// collectionEntries puts the collection name on repos, or takes it off them.
func collectionEntries(cfg *config.Config, profile, verb, name string, repos []string) ([]config.PlanEntry, error) {
	rules, err := cfg.Rules(profile)
	if err != nil {
		return nil, err
	}
	var out []config.PlanEntry
	for _, arg := range repos {
		match, err := normalizeMatch(arg)
		if err != nil {
			return nil, err
		}
		var names []string
		if i := entry(rules, match); i >= 0 {
			names = rules.Repos[i].Collections
		}
		if verb == "drop" && !slices.Contains(names, name) {
			return nil, fmt.Errorf("%s doesn't use the %s collection itself", match, name)
		}
		names = without(names, name)
		if verb == "use" {
			names = append(names, name)
		}
		out = append(out, config.PlanEntry{Profile: profile, Match: match, Collections: names})
	}
	return out, nil
}

func without[T comparable](list []T, x T) []T {
	return slices.DeleteFunc(slices.Clone(list), func(y T) bool { return x == y })
}

// printCollections lists each collection, what it holds, and what uses it.
func printCollections(w io.Writer, cfg *config.Config) {
	for _, x := range cfg.Collections {
		fmt.Fprintf(w, "%s:%s\n", x.Name, orNothing(contents(x)))
		uses := make([]string, 0, len(cfg.Repos))
		for _, u := range cfg.UsesOf(x.Name) {
			uses = append(uses, u.String())
		}
		fmt.Fprintf(w, "  used by: %s\n", orNone(uses))
	}
}

// contents lists what a collection holds.
func contents(x config.Collection) []string {
	var out []string
	for _, g := range x.Allow {
		out = append(out, "allow "+string(g))
	}
	for _, g := range x.Deny {
		out = append(out, "deny "+string(g))
	}
	for _, p := range x.ProtectedPaths {
		out = append(out, "protect "+p)
	}
	return out
}

func orNothing(items []string) string {
	if len(items) == 0 {
		return " empty"
	}
	return " " + strings.Join(items, ", ")
}
