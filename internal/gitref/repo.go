// Package gitref defines pure, validated value types shared across Hallpass:
// GitHub repository names, 20-byte Git SHA-1 object IDs, and credential
// storage references. Parsing happens once at the boundary; downstream code
// trusts these types without network or filesystem dependencies.
package gitref

import (
	"fmt"
	"regexp"
	"strings"
)

// Repo is an owner/name pair checked against GitHub's allowed characters, so
// it is safe to put in a URL path or SSH command.
type Repo struct {
	Owner, Name string
}

var repoPart = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

// ParseRepo accepts "owner/name", with an optional ".git" suffix or
// surrounding slashes. A name that still ends in ".git" is refused, since
// its String would parse as a different repo.
func ParseRepo(s string) (Repo, error) {
	s = strings.TrimSuffix(strings.Trim(s, "/"), ".git")
	owner, name, ok := strings.Cut(s, "/")
	if !ok || !repoPart.MatchString(owner) || !repoPart.MatchString(name) ||
		owner == "." || owner == ".." || name == "." || name == ".." || strings.HasSuffix(name, ".git") {
		return Repo{}, fmt.Errorf("not a GitHub repo path: %q", s)
	}
	return Repo{Owner: owner, Name: name}, nil
}

func (r Repo) String() string { return r.Owner + "/" + r.Name }

// Key is the repo in canonical lowercase form for map keys and comparisons:
// GitHub treats owner and name case-insensitively.
func (r Repo) Key() string { return strings.ToLower(r.String()) }
