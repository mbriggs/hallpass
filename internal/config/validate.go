package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/mbriggs/hallpass/internal/gitref"
)

// checkKeys refuses keys the config has no setting for. Ignoring one fails
// open: a misspelled access leaves a repo writable, and a misspelled
// protected_paths protects nothing.
func checkKeys(undecoded []toml.Key) error {
	unknown := map[string]bool{}
	var names []string
	inRepo := false
	for _, k := range undecoded {
		name := k.String()
		unknown[name] = true
		if len(k) > 1 && unknown[k[:len(k)-1].String()] {
			continue // a key inside an unknown table is named by the table
		}
		names = append(names, name)
		inRepo = inRepo || k[0] == "repo"
	}
	if len(names) == 0 {
		return nil
	}
	msg := fmt.Sprintf("hallpass has no setting named %s; fix the spelling or remove it", strings.Join(names, ", "))
	if inRepo {
		msg += ". Every key below a [[repo]] line belongs to that repo, so top-level keys like protected_branches go above the first [[repo]]"
	}
	return errors.New(msg)
}

func (c *Config) Validate() error {
	if c.Token != nil {
		if _, err := gitref.ParseKeyRef(c.Token.Secret); err != nil {
			return fmt.Errorf("token.secret: %w", err)
		}
		if c.Token.Source != "pat" && c.Token.Source != "login" {
			return fmt.Errorf("token.source must be pat or login, got %q", c.Token.Source)
		}
	}
	for _, k := range []struct {
		name string
		key  *Key
	}{{"ssh", c.SSH}, {"signing", c.Signing}} {
		if k.key == nil {
			continue
		}
		if _, err := gitref.ParseKeyRef(k.key.Key); err != nil {
			return fmt.Errorf("%s.key: %w", k.name, err)
		}
	}
	if err := checkGrants("global", c.Allow, c.Deny, true); err != nil {
		return err
	}
	if err := checkBranches(c.ProtectedBranches); err != nil {
		return err
	}
	if err := checkPaths("protected_paths", c.ProtectedPaths); err != nil {
		return err
	}
	if err := c.validateCollections(); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, r := range c.Repos {
		if err := c.checkCollections(r); err != nil {
			return err
		}
		// Only one entry per match takes effect, so a second would hold
		// policy and protected paths that silently don't apply.
		key := strings.ToLower(r.Match)
		if seen[key] {
			return fmt.Errorf("repo match %q appears twice; merge the entries", r.Match)
		}
		seen[key] = true
		owner, name, ok := strings.Cut(r.Match, "/")
		if !ok {
			return fmt.Errorf("repo match %q: want owner/name or owner/*", r.Match)
		}
		if name == "*" {
			name = "x"
		}
		if _, err := gitref.ParseRepo(owner + "/" + name); err != nil {
			return fmt.Errorf("repo match %q: %w", r.Match, err)
		}
		if r.Access != "" && r.Access != "read" && r.Access != "write" {
			return fmt.Errorf("repo %s: access must be read or write", r.Match)
		}
		if err := checkGrants("repo "+r.Match, r.Allow, r.Deny, false); err != nil {
			return err
		}
		if err := checkPaths("repo "+r.Match+": protected_paths", r.ProtectedPaths); err != nil {
			return err
		}
	}
	if err := validateAWSProfiles(c.AWS); err != nil {
		return err
	}
	if err := c.validateProfiles(); err != nil {
		return err
	}
	return c.validateTimed()
}

// checkBranches refuses protected branches the push check can't match,
// which would protect nothing. It matches a branch name, or a prefix
// followed by /*.
func checkBranches(patterns []string) error {
	for _, p := range patterns {
		name, _ := strings.CutSuffix(p, "/*")
		why := ""
		switch {
		case p == "":
			why = "is empty"
		case strings.HasPrefix(strings.ToLower(p), "refs/"):
			why = "starts with refs/"
		case strings.Contains(name, "*"):
			why = "has a * that isn't a trailing /*"
		case !gitref.ValidBranch(name):
			why = "isn't a valid branch name"
		}
		if why != "" {
			return fmt.Errorf("protected_branches: %q %s; write a branch name, like main, or a prefix and /*, like release/*", p, why)
		}
	}
	return nil
}

// checkPaths refuses protected paths the check can't read as one file or
// directory from the repo's root.
func checkPaths(layer string, paths []string) error {
	for _, p := range paths {
		why := ""
		switch {
		case p == "":
			why = "is empty"
		case strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/"):
			why = "starts or ends with /; write it from the repo's root, like scripts/deploy.sh"
		case strings.ContainsAny(p, "*?["):
			why = "has a pattern character; name a file or directory, which covers everything under it"
		case strings.ContainsRune(p, '\\'):
			why = "has a backslash; separate directories with /"
		case strings.ContainsFunc(p, func(r rune) bool { return r < ' ' || r == 0x7f }):
			why = "has a control character"
		}
		for seg := range strings.SplitSeq(p, "/") {
			if why == "" && (seg == "" || seg == "." || seg == "..") {
				why = "has an empty, . or .. part"
			}
		}
		if why != "" {
			return fmt.Errorf("%s: %q %s", layer, p, why)
		}
	}
	return nil
}

// checkGrants refuses a layer's grants that name nothing or that no policy
// may open, a field: grant outside the global lists, and a grant the layer
// both allows and denies.
func checkGrants(layer string, allow, deny []Grant, global bool) error {
	for _, g := range append(slices.Clone(allow), deny...) {
		if err := g.Check(); err != nil {
			return fmt.Errorf("%s: %w", layer, err)
		}
		if _, ok := g.Field(); ok && !global {
			return fmt.Errorf("%s: %s applies to every repo, so it goes in the global lists", layer, g)
		}
	}
	for _, g := range allow {
		if slices.Contains(deny, g) {
			return fmt.Errorf("%s: %s is both allowed and denied", layer, g)
		}
	}
	return nil
}
