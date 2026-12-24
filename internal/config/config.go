// Package config holds the broker's settings and the platform's fixed paths.
//
// The config file is root-owned and world-readable. It holds no secrets: the
// token and private keys live in files only the broker user can read, and
// the config only names them.
package config

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/mbriggs/hallpass/internal/apipolicy"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/op"
)

// Path is where the broker reads its config. Only root writes it.
const Path = "/etc/hallpass/hallpass.toml"

// ServiceUser is the account the broker runs as.
func ServiceUser() string {
	if runtime.GOOS == "darwin" {
		return "_hallpass"
	}
	return "hallpass"
}

// StateDir holds the credentials. Only the service user can enter it.
func StateDir() string {
	if runtime.GOOS == "darwin" {
		return "/var/db/hallpass"
	}
	return "/var/lib/hallpass"
}

// RunDir holds the sockets.
func RunDir() string {
	if runtime.GOOS == "darwin" {
		return "/var/db/hallpass/run"
	}
	return "/run/hallpass"
}

// Socket is where clients find one of the broker's sockets: "hallpass",
// "gh", or "ssh". HALLPASS_RUN_DIR overrides the directory and
// HALLPASS_PROFILE picks a profile's, which only changes where that client
// looks.
func Socket(name string) string {
	if p, err := ClientProfile(); err == nil && p != "" {
		return ProfileSocket(p, name)
	}
	return ServerSocket(name)
}

// ServerSocket is where the broker listens for clients of no profile.
func ServerSocket(name string) string {
	dir := RunDir()
	if d := os.Getenv("HALLPASS_RUN_DIR"); d != "" {
		dir = d
	}
	return dir + "/" + name + ".sock"
}

// Config is everything the broker knows. Each credential is optional.
type Config struct {
	// UIDs may use the broker. The kernel reports each client's uid, so this
	// holds regardless of socket permissions.
	UIDs []uint32 `toml:"uids"`
	// ProtectedBranches can't be pushed by agents in any repo, on top of
	// each repo's default branch. A trailing "/*" matches a prefix.
	ProtectedBranches []string `toml:"protected_branches"`
	// ProtectedPaths are files and directories agents can't change in any
	// repo, on top of gitpolicy.GuardedPaths. Each repo entry can add more.
	ProtectedPaths []string `toml:"protected_paths,omitempty"`
	// Allow and Deny change which operations agents may do, and what they
	// may read, in every repo. A repo entry's own lists override these.
	Allow []Grant `toml:"allow,omitempty"`
	Deny  []Grant `toml:"deny,omitempty"`

	Token   *Token `toml:"token,omitempty"`
	SSH     *Key   `toml:"ssh,omitempty"`
	Signing *Key   `toml:"signing,omitempty"`

	Repos []Repo       `toml:"repo"`
	AWS   []AWSProfile `toml:"aws,omitempty"`
	// Profiles are policies of their own, each on its own sockets.
	Profiles []Profile `toml:"profile,omitempty"`
	// Timed are grants that end by themselves.
	Timed []TimedGrant `toml:"grant,omitempty"`
	// profile is which of them this config is for, when ForProfile or
	// Rules made it.
	profile string
	// base is the config ForProfile started from, whose protected paths
	// hold in the profile too.
	base *Config

	// APIURL, GitURL, SSHAddr, SSHHostKeys, and STSURL point the broker at
	// fake services in tests. GitURL replaces https://github.com, where the
	// broker fetches without a credential. SSHHostKeys are authorized_keys
	// lines that replace GitHub's. STSURL replaces the regional AWS STS endpoint.
	APIURL      string   `toml:"api_url,omitempty"`
	GitURL      string   `toml:"git_url,omitempty"`
	SSHAddr     string   `toml:"ssh_addr,omitempty"`
	SSHHostKeys []string `toml:"ssh_host_keys,omitempty"`
	STSURL      string   `toml:"sts_url,omitempty"`
}

// Token is the GitHub token the broker uses for HTTPS git and gh.
type Token struct {
	// Secret names where it's stored: "tpm:/path" or "file:/path".
	Secret string `toml:"secret"`
	// Source is "pat" for a classic PAT the user pasted, or "login" for a
	// device login.
	Source  string    `toml:"source"`
	Login   string    `toml:"login"`
	Created time.Time `toml:"created"`
	// Expires is zero for tokens that don't expire.
	Expires time.Time `toml:"expires,omitzero"`
}

// Key is a P-256 key the broker signs with.
type Key struct {
	Key    string `toml:"key"`
	Public string `toml:"public"` // authorized_keys format
}

// Repo is one allowlist entry.
type Repo struct {
	// Match is "owner/name" or "owner/*".
	Match string `toml:"match"`
	// Access is "write", the default, or "read".
	Access string `toml:"access,omitempty"`
	// Allow and Deny override the global lists for the repos this entry
	// covers. An exact entry's lists override an "owner/*" entry's.
	Allow []Grant `toml:"allow,omitempty"`
	Deny  []Grant `toml:"deny,omitempty"`
	// ProtectedPaths add to the global ones for the repos this entry covers.
	ProtectedPaths []string `toml:"protected_paths,omitempty"`
}

// Grant is one entry of an allow or deny list:
//
//	pr.merge                             an operation
//	field:Repository.hasProjectsEnabled  a field reads may see of a repo or
//	                                     account outside the one named
//	                                     (global lists only)
//	read:deployments/#                   a GET route under /repos/{owner}/{repo}
type Grant string

// Op returns the operation g names, if it names one.
func (g Grant) Op() (op.Op, bool) {
	if strings.Contains(string(g), ":") {
		return "", false
	}
	return op.Op(g), true
}

// Field returns the Type.field g names, if it names one.
func (g Grant) Field() (string, bool) { return strings.CutPrefix(string(g), "field:") }

// Read returns the read pattern g names, if it names one.
func (g Grant) Read() (string, bool) { return strings.CutPrefix(string(g), "read:") }

// Check refuses a grant that names nothing, which would otherwise allow or
// deny nothing, and one no policy may open.
func (g Grant) Check() error {
	if f, ok := g.Field(); ok {
		return apipolicy.CheckField(f)
	}
	if r, ok := g.Read(); ok {
		return apipolicy.CheckRead(r)
	}
	if o, ok := g.Op(); ok {
		if _, known := op.Lookup(string(o)); known {
			return nil
		}
	}
	return fmt.Errorf("no operation is named %q. hallpass policy show lists them; field: and read: name API reads", g)
}

// Rule is what the config says about one repo.
type Rule struct {
	Write bool
	// Ops is what agents may do there, when Write is set.
	Ops op.Set
	// Paths are the config's protected paths there, from every layer.
	Paths []string
}

// Decision is whether agents may do one operation in a repo, and which
// layer of the config decided: "default", "global", or an entry's match.
type Decision struct {
	Op   op.Op
	On   bool
	From string
}

// Allowed returns the rule for repo. For access, an exact entry wins over
// "owner/*".
func (c *Config) Allowed(repo gitref.Repo) (Rule, bool) {
	wild, exact := c.entries(repo)
	best := exact
	if best == nil {
		best = wild
	}
	if best == nil {
		return Rule{}, false
	}
	var ops op.Set
	for _, d := range c.decide(wild, exact, c.timed(repo, time.Now())) {
		if d.On {
			ops = ops.With(d.Op)
		}
	}
	var paths []string
	for _, l := range c.PathLayers(repo) {
		paths = append(paths, l.Paths...)
	}
	return Rule{Write: best.Access != "read", Ops: ops, Paths: paths}, true
}

// PathLayer is the protected paths one layer of the config adds: "global",
// or an entry's match.
type PathLayer struct {
	From  string
	Paths []string
}

// PathLayers lists the layers that protect paths in repo. Every layer
// adds to the ones before it, and none removes a path, so a narrower entry
// can't open what a broader one protects.
func (c *Config) PathLayers(repo gitref.Repo) []PathLayer {
	var ls []PathLayer
	global := "global"
	if c.base != nil {
		ls = c.base.PathLayers(repo)
		global = "profile " + c.profile
	}
	if len(c.ProtectedPaths) > 0 {
		ls = append(ls, PathLayer{global, c.ProtectedPaths})
	}
	wild, exact := c.entries(repo)
	for _, e := range []*Repo{wild, exact} {
		if e != nil && len(e.ProtectedPaths) > 0 {
			ls = append(ls, PathLayer{e.Match, e.ProtectedPaths})
		}
	}
	return ls
}

// Anonymous reports whether the broker may send a read it doesn't cover to
// GitHub without the token, or a git fetch of a repo outside the allowlist
// without any credential. repo is the repo the read names, or nil for a
// path outside /repos, which only the global lists decide.
func (c *Config) Anonymous(repo *gitref.Repo) bool {
	var wild, exact *Repo
	if repo != nil {
		wild, exact = c.entries(*repo)
	}
	for _, d := range c.decide(wild, exact, nil) {
		if d.Op == op.Anonymous {
			return d.On
		}
	}
	return false
}

// Decide explains what agents may do in repo, one Decision per operation in
// op.All's order. ok is false when the allowlist doesn't cover repo.
func (c *Config) Decide(repo gitref.Repo) (ds []Decision, ok bool) {
	wild, exact := c.entries(repo)
	return c.decide(wild, exact, c.timed(repo, time.Now())), wild != nil || exact != nil
}

// decide applies the layers in order: defaults, temporary grants, global,
// owner/*, exact. The last layer that names an operation decides it.
func (c *Config) decide(wild, exact *Repo, timed []TimedGrant) []Decision {
	ds := make([]Decision, len(op.All))
	at := map[op.Op]int{}
	for i, info := range op.All {
		ds[i] = Decision{Op: info.Op, On: info.On, From: "default"}
		at[info.Op] = i
	}
	apply := func(from string, allow, deny []Grant) {
		for _, g := range allow {
			if o, ok := g.Op(); ok {
				if idx, known := at[o]; known {
					ds[idx] = Decision{Op: o, On: true, From: from}
				}
			}
		}
		for _, g := range deny {
			if o, ok := g.Op(); ok {
				if idx, known := at[o]; known {
					ds[idx] = Decision{Op: o, On: false, From: from}
				}
			}
		}
	}
	for _, g := range timed {
		apply(g.from(), g.Allow, nil)
	}
	apply("global", c.Allow, c.Deny)
	for _, e := range []*Repo{wild, exact} {
		if e != nil {
			apply(e.Match, e.Allow, e.Deny)
		}
	}
	return ds
}

// entries finds the "owner/*" and exact entries covering repo.
func (c *Config) entries(repo gitref.Repo) (wild, exact *Repo) {
	for i := range c.Repos {
		e := &c.Repos[i]
		owner, name, _ := strings.Cut(e.Match, "/")
		if !strings.EqualFold(owner, repo.Owner) {
			continue
		}
		switch {
		case strings.EqualFold(name, repo.Name):
			exact = e
		case name == "*":
			wild = e
		}
	}
	return wild, exact
}

func (c *Config) API() string {
	if c.APIURL != "" {
		return strings.TrimRight(c.APIURL, "/")
	}
	return "https://api.github.com"
}

// Load reads the config. A missing file is an empty config: the broker runs
// and refuses everything until root adds credentials.
func Load(path string) (*Config, error) {
	var c Config
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		if os.IsNotExist(err) {
			return &c, nil
		}
		return nil, err
	}
	if err := checkKeys(md.Undecoded()); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Grants is the config's field: and read: grants, for the classifiers.
func (c *Config) Grants() *apipolicy.Grants {
	g := &apipolicy.Grants{Fields: compileFields(c.Allow, c.Deny)}
	g.Reads = func(repo gitref.Repo) []apipolicy.ReadLayer {
		var layers []apipolicy.ReadLayer
		for _, t := range c.timed(repo, time.Now()) {
			layers = append(layers, t.reads())
		}
		return append(layers, c.readLayers(c.entries(repo))...)
	}
	return g
}

// readLayers are the read lists the user wrote, broadest first.
func (c *Config) readLayers(wild, exact *Repo) []apipolicy.ReadLayer {
	layers := []apipolicy.ReadLayer{readLayer("global", c.Allow, c.Deny)}
	for _, e := range []*Repo{wild, exact} {
		if e != nil {
			layers = append(layers, readLayer(e.Match, e.Allow, e.Deny))
		}
	}
	return layers
}

func compileFields(allow, deny []Grant) map[string]bool {
	fields := map[string]bool{}
	for _, x := range allow {
		if f, ok := x.Field(); ok {
			fields[f] = true
		}
	}
	for _, x := range deny {
		if f, ok := x.Field(); ok {
			fields[f] = false
		}
	}
	return fields
}

func readLayer(from string, allow, deny []Grant) apipolicy.ReadLayer {
	l := apipolicy.ReadLayer{From: from}
	for _, g := range allow {
		if r, ok := g.Read(); ok {
			l.Allow = append(l.Allow, r)
		}
	}
	for _, g := range deny {
		if r, ok := g.Read(); ok {
			l.Deny = append(l.Deny, r)
		}
	}
	return l
}

// Write saves the config root-owned and world-readable, through a temp file
// so a reader never sees half of it. It drops temporary grants that have ended.
func (c *Config) Write(path string) error {
	c.Timed = c.LiveTimed(time.Now())
	if err := c.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(dirOf(path), 0o755); err != nil { //nolint:gosec // clients read the config as any user; it holds no secrets
		return err
	}
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // clients read the config as any user; it holds no secrets
	if err != nil {
		return err
	}
	fmt.Fprintln(f, "# Written by hallpass. Holds no secrets. Edit it with hallpass allow,")
	fmt.Fprintln(f, "# disallow, policy, login, install-pat, ssh-key, signing-key, and aws, as root.")
	if err := toml.NewEncoder(f).Encode(c); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func dirOf(path string) string {
	i := strings.LastIndexByte(path, '/')
	if i <= 0 {
		return "/"
	}
	return path[:i]
}
