package config

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// maxProfiles bounds the profiles, since each brings its own connections and
// the service has one memory limit for them all.
const maxProfiles = 8

// Profile is a policy of its own for some agents, like those in one
// container. It gets its own sockets, and the socket a request arrives on
// picks the policy, so a client has no say in it.
//
// It takes nothing from the top level that would let an agent do more: no
// repos, no allows, no signing, no AWS. It does take the top level's denies,
// which it can undo by naming them, and the protected branches and paths,
// which it can't.
type Profile struct {
	Name string `toml:"name"`
	// ID tells this profile from an earlier one with the same name, whose
	// branches and sockets it must not get. hallpass profile add makes it up.
	ID string `toml:"id,omitempty"`
	// SharedUID accepts that a uid here also belongs to the top level or to
	// another profile. Then the uid check can't tell those agents apart, and
	// only what a container mounts keeps one from the other's sockets. Every
	// profile that shares a uid has to accept it.
	SharedUID bool `toml:"shared_uid,omitempty"`
	// UIDs may use this profile's sockets. A container without a user
	// namespace shows its processes' uids unchanged.
	UIDs              []uint32 `toml:"uids"`
	ProtectedBranches []string `toml:"protected_branches,omitempty"`
	ProtectedPaths    []string `toml:"protected_paths,omitempty"`
	Allow             []Grant  `toml:"allow,omitempty"`
	Deny              []Grant  `toml:"deny,omitempty"`
	// Signing lets agents sign commits with the signing key.
	Signing bool `toml:"signing,omitempty"`
	// AWS names the AWS profiles agents may get sessions for.
	AWS   []string `toml:"aws,omitempty"`
	Repos []Repo   `toml:"repo,omitempty"`
}

var profileName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// CheckProfileName refuses a name that can't be a directory and a flag value.
func CheckProfileName(name string) error {
	if !profileName.MatchString(name) || name == "default" {
		return fmt.Errorf("profile name %q: want 1 to 32 lowercase letters, digits, and dashes, starting with a letter or digit, and not default", name)
	}
	return nil
}

// FindProfile returns the profile with name, to read or change.
func (c *Config) FindProfile(name string) (*Profile, error) {
	for i := range c.Profiles {
		if c.Profiles[i].Name == name {
			return &c.Profiles[i], nil
		}
	}
	return nil, fmt.Errorf("no profile is named %q. hallpass profile list shows them", name)
}

// Rules returns the lists commands edit, as a config of their own: c's when
// name is "", else the profile's as written. SetRules puts them back.
func (c *Config) Rules(name string) (*Config, error) {
	if name == "" {
		return c, nil
	}
	p, err := c.FindProfile(name)
	if err != nil {
		return nil, err
	}
	return p.rules(c), nil
}

// rules is p's lists as a config of their own. Collections come from c, for
// the entries that use them, and SetRules doesn't store them.
func (p *Profile) rules(c *Config) *Config {
	return &Config{
		profile: p.Name, UIDs: p.UIDs,
		ProtectedBranches: p.ProtectedBranches, ProtectedPaths: p.ProtectedPaths,
		Allow: p.Allow, Deny: p.Deny, Repos: p.Repos,
		Collections: c.Collections,
	}
}

// SetRules stores lists that Rules returned and a command changed.
func (c *Config) SetRules(r *Config) error {
	if r == c {
		return nil
	}
	p, err := c.FindProfile(r.profile)
	if err != nil {
		return err
	}
	p.Allow, p.Deny, p.Repos = r.Allow, r.Deny, r.Repos
	return nil
}

// ForProfile is the config the broker serves name's sockets with.
func (c *Config) ForProfile(name string) (*Config, error) {
	p, err := c.FindProfile(name)
	if err != nil {
		return nil, err
	}
	out := p.rules(c)
	out.base = c
	out.revision = c.revision
	out.UIDs = slices.Clone(p.UIDs)
	out.ProtectedBranches = slices.Concat(c.ProtectedBranches, p.ProtectedBranches)
	out.Deny = slices.Clone(p.Deny)
	for _, g := range c.Deny {
		if !slices.Contains(p.Allow, g) && !slices.Contains(out.Deny, g) {
			out.Deny = append(out.Deny, g)
		}
	}
	out.Timed = c.Timed
	out.Token, out.SSH = c.Token, c.SSH
	if p.Signing {
		out.Signing = c.Signing
	}
	for _, a := range c.AWS {
		if slices.Contains(p.AWS, a.Name) {
			out.AWS = append(out.AWS, a)
		}
	}
	out.APIURL, out.GitURL, out.STSURL = c.APIURL, c.GitURL, c.STSURL
	out.SSHAddr, out.SSHHostKeys = c.SSHAddr, c.SSHHostKeys
	return out, nil
}

func (c *Config) validateProfiles() error {
	if len(c.Profiles) > maxProfiles {
		return fmt.Errorf("%d profiles, and hallpass serves at most %d", len(c.Profiles), maxProfiles)
	}
	seen := map[string]bool{}
	for i := range c.Profiles {
		p := &c.Profiles[i]
		if err := CheckProfileName(p.Name); err != nil {
			return err
		}
		if seen[p.Name] {
			return fmt.Errorf("profile %s appears twice", p.Name)
		}
		seen[p.Name] = true
		if len(p.UIDs) == 0 {
			return fmt.Errorf("profile %s: uids is empty, so nothing could use it", p.Name)
		}
		for _, name := range p.AWS {
			if !slices.ContainsFunc(c.AWS, func(a AWSProfile) bool { return a.Name == name }) {
				return fmt.Errorf("profile %s: aws names %q, which no [[aws]] entry has", p.Name, name)
			}
		}
		if err := c.checkSharedUIDs(p); err != nil {
			return err
		}
		if err := p.rules(c).Validate(); err != nil {
			return fmt.Errorf("profile %s: %w", p.Name, err)
		}
	}
	return nil
}

// checkSharedUIDs refuses a uid in two places unless the profile accepts it.
func (c *Config) checkSharedUIDs(p *Profile) error {
	for _, uid := range p.UIDs {
		other := ""
		if slices.Contains(c.UIDs, uid) {
			other = "the top level"
		}
		for i := range c.Profiles {
			q := &c.Profiles[i]
			if q.Name != p.Name && slices.Contains(q.UIDs, uid) {
				other = "profile " + q.Name
			}
		}
		if other != "" && !p.SharedUID {
			return fmt.Errorf("profile %s: uid %d also belongs to %s, so an agent that can reach both sets of sockets gets both policies. If only a container's mounts separate them, set shared_uid = true in profile %s", p.Name, uid, other, p.Name)
		}
	}
	return nil
}

// ProfilesDir holds a directory of sockets for each profile. It's outside
// RunDir on Linux, where systemd makes RunDir and the broker can't write.
func ProfilesDir() string {
	if d := os.Getenv("HALLPASS_RUN_DIR"); d != "" {
		return d + "/profiles"
	}
	if runtime.GOOS == "darwin" {
		return RunDir() + "/profiles"
	}
	return "/run/hallpass-profiles"
}

// ProfileSocket is one of a profile's sockets.
func ProfileSocket(profile, name string) string {
	return ProfilesDir() + "/" + profile + "/" + name + ".sock"
}

// ClientProfile is the profile this process asks for, from HALLPASS_PROFILE.
// It only picks which sockets the client tries. The broker checks who
// connects to them.
func ClientProfile() (string, error) {
	name := os.Getenv("HALLPASS_PROFILE")
	if name == "" {
		return "", nil
	}
	if err := CheckProfileName(name); err != nil {
		return "", errors.New("HALLPASS_PROFILE: " + err.Error())
	}
	return name, nil
}

// Profile names the profile s serves, or "" for the top level.
func (s *Snapshot) Profile() string { return s.profile }

// policyCommand matches the commands a refusal suggests that edit a policy.
var policyCommand = regexp.MustCompile(`(sudo /opt/hallpass/bin/hallpass )((?:allow|policy allow|ledger add) )`)

// Advise makes the command a refusal suggests change the profile that
// refused, not the top level, which would open the repo to other agents.
func (s *Snapshot) Advise(msg string) string {
	if s.profile == "" || !strings.Contains(msg, "sudo ") {
		return msg
	}
	return policyCommand.ReplaceAllString(msg, "${1}--profile "+s.profile+" ${2}")
}
