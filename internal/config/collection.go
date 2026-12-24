package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/mbriggs/hallpass/internal/apipolicy"
)

// Collection is a named policy that repo entries refer to, so that changing
// it changes every repo that uses it.
//
// It holds only what makes sense for many repos at once. Access stays with
// the entry, so changing a collection never makes a read-only repo writable.
type Collection struct {
	Name           string   `toml:"name" json:"name"`
	Allow          []Grant  `toml:"allow,omitempty" json:"allow"`
	Deny           []Grant  `toml:"deny,omitempty" json:"deny"`
	ProtectedPaths []string `toml:"protected_paths,omitempty" json:"protected_paths"`
}

var collectionName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// CheckCollectionName refuses a name that would be confusing in a command or
// in what policy show prints.
func CheckCollectionName(name string) error {
	if !collectionName.MatchString(name) || name == "default" || name == "global" {
		return fmt.Errorf("collection name %q: want 1 to 32 lowercase letters, digits, and dashes, starting with a letter or digit, and not default or global", name)
	}
	return nil
}

// FindCollection returns the collection with name, to read or change.
func (c *Config) FindCollection(name string) (*Collection, error) {
	for i := range c.Collections {
		if c.Collections[i].Name == name {
			return &c.Collections[i], nil
		}
	}
	return nil, fmt.Errorf("no collection is named %q. hallpass collection list shows them", name)
}

// Use is one repo entry that refers to a collection.
type Use struct {
	// Profile is the entry's profile, or "" for the top level.
	Profile string `json:"profile"`
	Match   string `json:"match"`
}

func (u Use) String() string {
	if u.Profile == "" {
		return u.Match
	}
	return u.Match + " in profile " + u.Profile
}

// UsesOf lists the entries that refer to the collection name, in every
// profile.
func (c *Config) UsesOf(name string) []Use {
	var out []Use
	add := func(profile string, repos []Repo) {
		for _, r := range repos {
			if slices.Contains(r.Collections, name) {
				out = append(out, Use{profile, r.Match})
			}
		}
	}
	add("", c.Repos)
	for _, p := range c.Profiles {
		add(p.Name, p.Repos)
	}
	return out
}

// RemoveCollection removes a collection nothing uses. Dropping one in use
// would quietly drop its denies and protected paths too.
func (c *Config) RemoveCollection(name string) error {
	if _, err := c.FindCollection(name); err != nil {
		return err
	}
	if uses := c.UsesOf(name); len(uses) > 0 {
		return fmt.Errorf("%s still uses the %s collection; take it off first", uses[0], name)
	}
	c.Collections = slices.DeleteFunc(c.Collections, func(x Collection) bool { return x.Name == name })
	return nil
}

func (c *Config) validateCollections() error {
	seen := map[string]bool{}
	for _, x := range c.Collections {
		if err := CheckCollectionName(x.Name); err != nil {
			return err
		}
		if seen[x.Name] {
			return fmt.Errorf("collection %s appears twice", x.Name)
		}
		seen[x.Name] = true
		if err := checkGrants("collection "+x.Name, x.Allow, x.Deny, false); err != nil {
			return err
		}
		if err := checkPaths("collection "+x.Name+": protected_paths", x.ProtectedPaths); err != nil {
			return err
		}
	}
	return nil
}

// checkCollections refuses an entry that names a collection there isn't.
// Ignoring the name would drop whatever the user thinks it denies.
func (c *Config) checkCollections(r Repo) error {
	for i, name := range r.Collections {
		if _, err := c.FindCollection(name); err != nil {
			return fmt.Errorf("repo %s: %w", r.Match, err)
		}
		if slices.Contains(r.Collections[:i], name) {
			return errors.New("repo " + r.Match + ": collections names " + name + " twice")
		}
	}
	return nil
}

// layer is one list the user wrote, as it applies to a repo.
type layer struct {
	from        string
	allow, deny []Grant
	paths       []string
}

// layers lists what the user wrote that covers a repo, broadest first: the
// global lists, then for owner/* and for the exact entry, its collections and
// its own lists. The last layer to name something decides it.
//
// An entry's collections count as one layer, whatever their order: all their
// allows come before all their denies, so a deny in any of them wins. The
// entry's own lists come after and can override them.
func (c *Config) layers(wild, exact *Repo) []layer {
	out := []layer{{from: "global", allow: c.Allow, deny: c.Deny}}
	for _, e := range []*Repo{wild, exact} {
		if e == nil {
			continue
		}
		var denies []layer
		for _, name := range e.Collections {
			x, err := c.FindCollection(name)
			if err != nil {
				continue // Validate refuses this config
			}
			from := "the " + name + " collection on " + e.Match
			out = append(out, layer{from: from, allow: x.Allow, paths: x.ProtectedPaths})
			denies = append(denies, layer{from: from, deny: x.Deny})
		}
		out = append(out, denies...)
		out = append(out, layer{from: e.Match, allow: e.Allow, deny: e.Deny, paths: e.ProtectedPaths})
	}
	return out
}

// readLayers are the read lists the user wrote, broadest first.
func (c *Config) readLayers(wild, exact *Repo) []apipolicy.ReadLayer {
	var out []apipolicy.ReadLayer
	for _, l := range c.layers(wild, exact) {
		out = append(out, readLayer(l.from, l.allow, l.deny))
	}
	return out
}

// entryPaths are the protected paths that a repo's entries add.
func (c *Config) entryPaths(wild, exact *Repo) []PathLayer {
	var out []PathLayer
	for _, l := range c.layers(wild, exact) {
		if len(l.paths) > 0 {
			out = append(out, PathLayer{l.from, l.paths})
		}
	}
	return out
}
