package system

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/mbriggs/hallpass/internal/config"
)

// profileGH holds a gh config directory for each profile.
const profileGH = "/etc/hallpass/profiles"

// Files the client config points git at. Tests change them.
var (
	SigningPub     = "/etc/hallpass/signing.pub"
	AllowedSigners = "/etc/hallpass/allowed_signers"
)

// GitConfigText is the git config for the credentials cfg has. Each section
// appears only when its credential exists, so a machine with only a signing
// key leaves git's transport alone.
func GitConfigText(cfg *config.Config) string {
	var b strings.Builder
	b.WriteString("# Written by hallpass from " + config.Path + ". Don't edit; rerun\n")
	b.WriteString("# sudo " + Binary + " install after changing credentials.\n")
	b.WriteString("# Included from git's system config.\n")

	forms := func(base string) string {
		return fmt.Sprintf("\tinsteadOf = https://github.com/%s\n\tinsteadOf = git@github.com:%s\n\tinsteadOf = ssh://git@github.com/%s\n", base, base, base)
	}
	if cfg.Token != nil || cfg.SSH != nil {
		b.WriteString(`
# git reaches github.com only through the hallpass broker, which holds the
# credentials and checks every request.
`)
	}
	// git reaches GitHub over SSH only. With a token and no SSH key, git
	// still goes to the broker, which refuses it and says to create a key,
	// so it can't fall through to the user's own credentials.
	if cfg.Token != nil || cfg.SSH != nil {
		b.WriteString("\n[url \"ssh://git@github.com/\"]\n" + forms(""))
		b.WriteString(`
# The wrapper sends github.com to the broker and runs ssh for other hosts.
[core]
	sshCommand = ` + Binary + ` ssh
[ssh]
	# Tell git it's OpenSSH-compatible, so it passes -p and GIT_PROTOCOL.
	variant = ssh
`)
	}
	if cfg.Token != nil || cfg.SSH != nil {
		b.WriteString(`
# A request that reaches a credential helper went around the broker. The
# hallpass helper tells git to stop, instead of prompting or falling through
# to a keyring token.
[credential "https://github.com"]
	helper =
	helper = ` + Binary + ` credential
[credential "http://github.com"]
	helper =
	helper = ` + Binary + ` credential
`)
	}
	if cfg.Signing != nil {
		b.WriteString(`
# Commits and tags are signed by the broker's signing key.
[gpg]
	format = ssh
[gpg "ssh"]
	program = ` + SignBinary + `
	allowedSignersFile = ` + AllowedSigners + `
[user]
	signingkey = ` + SigningPub + `
[commit]
	gpgsign = true
[tag]
	gpgsign = true
`)
	}
	b.WriteString(`
[alias]
	# git personal push, git personal fetch, ...: git without this file, so
	# with your own credentials.
	personal = "!GIT_CONFIG_NOSYSTEM=1 git"
`)
	return b.String()
}

// GHConfigText is gh's config.yml for brokered gh. version: "1" stops gh
// from trying to migrate, and failing to write, this read-only file.
func GHConfigText(socket string) string {
	return `# Written by hallpass install. gh sends every request to the broker.
version: "1"
git_protocol: https
prompt: disabled
telemetry: disabled
http_unix_socket: ` + socket + `
`
}

// GHHostsText makes gh believe it's logged in. The token is a placeholder;
// the broker drops it and adds the real one.
const GHHostsText = `# Written by hallpass install. The token is a placeholder.
github.com:
    users:
        hallpass:
            oauth_token: hallpass-brokered
    git_protocol: https
    oauth_token: hallpass-brokered
    user: hallpass
`

// WriteClientConfig writes the git and gh config for cfg and includes the git
// config from git's system config.
func WriteClientConfig(cfg *config.Config) error {
	if err := os.MkdirAll(filepath.Dir(GitConfig), 0o755); err != nil { //nolint:gosec // the client config is read by every user
		return err
	}
	if err := writeRoot(GitConfig, GitConfigText(cfg)); err != nil {
		return err
	}
	if cfg.Signing != nil {
		if err := writeRoot(SigningPub, cfg.Signing.Public+"\n"); err != nil {
			return err
		}
		if err := writeRoot(AllowedSigners, `* namespaces="git" `+cfg.Signing.Public+"\n"); err != nil {
			return err
		}
	} else {
		_ = os.Remove(SigningPub)
		_ = os.Remove(AllowedSigners)
	}
	if cfg.Token != nil {
		if err := os.MkdirAll(GHConfig, 0o755); err != nil { //nolint:gosec // the gh config is read by every user; the token stays in the broker
			return err
		}
		if err := writeRoot(GHConfig+"/config.yml", GHConfigText(config.RunDir()+"/gh.sock")); err != nil {
			return err
		}
		if err := writeRoot(GHConfig+"/hosts.yml", GHHostsText); err != nil {
			return err
		}
	} else {
		_ = os.RemoveAll(GHConfig)
	}
	if err := writeProfileGH(cfg); err != nil {
		return err
	}
	gits := gitBinaries()
	if len(gits) == 0 {
		fmt.Fprintf(os.Stderr, "Found no git. Add this to your git's system config:\n  [include]\n  \tpath = %s\n", GitConfig)
		return nil
	}
	for _, git := range gits {
		if err := includeGitConfig(git); err != nil {
			return err
		}
	}
	return nil
}

// GHConfigDir is the gh config for a profile, or for the top level when
// profile is "".
func GHConfigDir(profile string) string {
	if profile == "" {
		return GHConfig
	}
	return profileGH + "/" + profile
}

// writeProfileGH writes a gh config for each profile, which differs only in
// the socket it names.
func writeProfileGH(cfg *config.Config) error {
	if err := os.RemoveAll(profileGH); err != nil {
		return err
	}
	if cfg.Token == nil {
		return nil
	}
	for _, p := range cfg.Profiles {
		dir := GHConfigDir(p.Name)
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // as GHConfig
			return err
		}
		if err := writeRoot(dir+"/config.yml", GHConfigText(config.ProfileSocket(p.Name, "gh"))); err != nil {
			return err
		}
		if err := writeRoot(dir+"/hosts.yml", GHHostsText); err != nil {
			return err
		}
	}
	return nil
}

// gitBinaries lists the gits the user might run. Each may read a different
// system config, so each gets the include. Several can share one file, which
// includeGitConfig handles.
func gitBinaries() []string {
	var out []string
	add := func(p string) {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if p, err := exec.LookPath("git"); err == nil {
		add(p)
	}
	if runtime.GOOS == "darwin" {
		// /usr/bin/git is a shim. Without the Command Line Tools it opens
		// their installer instead of running.
		if exec.Command("/usr/bin/xcode-select", "-p").Run() == nil {
			add("/usr/bin/git")
		}
		add("/opt/homebrew/bin/git")
		add("/usr/local/bin/git")
	}
	return out
}

func includeGitConfig(git string) error {
	get, err := gitCommand(git, "config", "--system", "--get-all", "include.path")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Skipped %s: %v. Add this to its system config:\n  [include]\n  \tpath = %s\n", git, err, GitConfig)
		return nil
	}
	out, _ := get.Output()
	for line := range strings.SplitSeq(string(out), "\n") {
		if strings.TrimSpace(line) == GitConfig {
			return nil
		}
	}
	add, err := gitCommand(git, "config", "--system", "--add", "include.path", GitConfig)
	if err != nil {
		return err
	}
	add.Stdout, add.Stderr = os.Stderr, os.Stderr
	if err := add.Run(); err != nil {
		return fmt.Errorf("%s config --system --add include.path: %w", git, err)
	}
	fmt.Fprintf(os.Stderr, "Included %s from the system config of %s.\n", GitConfig, git)
	return nil
}

// gitCommand prepares git to run from a root command. It runs as root only
// when root controls the binary. A git the user could replace, such as
// Homebrew's, runs as the user who ran sudo: its system config is in a
// directory that user can write, so root adds nothing there.
func gitCommand(git string, args ...string) (*exec.Cmd, error) {
	resolved, err := filepath.EvalSymlinks(git)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(resolved, args...)
	cmd.Env = []string{"PATH=" + rootPath}
	if os.Geteuid() != 0 || rootOwnedFile(resolved) == nil {
		return cmd, nil
	}
	uid, err := sudoID("SUDO_UID")
	if err != nil {
		return nil, fmt.Errorf("root doesn't control it and %w", err)
	}
	gid, err := sudoID("SUDO_GID")
	if err != nil {
		return nil, fmt.Errorf("root doesn't control it and %w", err)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}}
	return cmd, nil
}

// rootOwnedFile checks that only root can change the file at path or swap it
// for another.
func rootOwnedFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", path)
	case !ok || st.Uid != 0:
		return fmt.Errorf("%s is not owned by root", path)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s is writable by users other than root", path)
	}
	return RootControlled(filepath.Dir(path))
}

// writeRoot replaces path with a root-owned, world-readable file.
func writeRoot(path, content string) error {
	tmp := path + ".new"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // writeRoot makes world-readable files on purpose
	if err != nil {
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
