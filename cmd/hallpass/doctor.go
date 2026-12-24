package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mbriggs/hallpass/internal/client"
	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/keys"
	"github.com/mbriggs/hallpass/internal/system"
	"github.com/mbriggs/hallpass/internal/wire"
)

// doctor checks this machine's side: the broker answers, every git reads
// hallpass's config and nothing overrides it, and gh and signing are wired
// up. status --check covers the broker's credentials and GitHub. doctor
// changes nothing.
func doctor(args []string) error {
	d := &checkup{out: os.Stdout, ghConfig: system.GHConfig}
	d.run()
	if d.failed > 0 {
		return fmt.Errorf("%d checks failed", d.failed)
	}
	return nil
}

type checkup struct {
	out    io.Writer
	failed int
	cfg    *config.Config
	st     *wire.Status
	// ghConfig is the gh config directory for this client's sockets.
	ghConfig string
}

func (d *checkup) okf(format string, a ...any) { fmt.Fprintf(d.out, "ok    "+format+"\n", a...) }
func (d *checkup) warnf(format string, a ...any) {
	fmt.Fprintf(d.out, "warn  "+format+"\n", a...)
}
func (d *checkup) failf(fix, format string, a ...any) {
	d.failed++
	fmt.Fprintf(d.out, "FAIL  "+format+"\n", a...)
	if fix != "" {
		fmt.Fprintf(d.out, "      fix: %s\n", fix)
	}
}

func (d *checkup) run() {
	if _, err := os.Stat(system.Binary); err != nil {
		d.failf("sudo ./hallpass install", "hallpass isn't installed: %s is missing", system.Binary)
		return
	}
	cfg, err := config.Load(config.Path)
	if err != nil {
		d.failf("", "can't read %s: %v", config.Path, err)
		return
	}
	d.cfg = cfg
	if profile, _ := config.ClientProfile(); profile != "" {
		d.ghConfig = system.GHConfigDir(profile)
	}
	if !d.broker() {
		return
	}
	// In a container the mount picks the profile, so only the broker knows.
	if p := d.st.Profile; p != "" {
		if d.cfg, err = cfg.ForProfile(p); err != nil {
			d.failf("", "%s doesn't match the running broker: %v", config.Path, err)
			return
		}
	}
	d.gits()
	d.overrides()
	d.gh()
	d.signing()
	d.aws()
	d.otherCredentials()
}

func (d *checkup) broker() bool {
	resp, err := client.Ask(config.Socket("hallpass"), wire.Request{Op: "status"})
	if err != nil {
		d.failf("rerun sudo "+system.Binary+" install, then check "+system.LogHint(), "the broker doesn't answer: %v", err)
		return false
	}
	d.st = resp.Status
	d.okf("the broker answers at %s", config.Socket("hallpass"))
	if want := fileHash(system.Binary); d.st.Binary != "" && want != "" && d.st.Binary != want {
		d.failf("sudo "+system.Binary+" install", "the running broker is an older build than %s", system.Binary)
	}
	for _, name := range []string{"gh", "ssh"} {
		c, err := net.DialTimeout("unix", config.Socket(name), 2*time.Second)
		if err != nil {
			d.failf("rerun sudo "+system.Binary+" install", "the %s socket doesn't answer: %v", name, err)
			continue
		}
		c.Close()
	}
	for name, c := range map[string]*wire.CredStatus{"token": d.st.Token, "ssh key": d.st.SSH, "signing key": d.st.Signing} {
		if c != nil && c.Problem != "" {
			d.failf("hallpass status explains; set the credential up again", "the %s didn't load: %s", name, c.Problem)
		}
	}
	for _, a := range d.st.AWS {
		if a.Problem != "" {
			d.failf("hallpass status explains; re-add it with sudo "+system.Binary+" aws add "+a.Name+" --role-arn "+a.RoleARN, "AWS profile %s didn't load: %s", a.Name, a.Problem)
		}
	}
	d.plainCredentials()
	if d.st.Token == nil && d.st.SSH == nil && d.st.Signing == nil && len(d.st.AWS) == 0 {
		d.warnf("the broker has no credentials yet, so nothing goes through it. See %s help", system.Binary)
	}
	return true
}

// plainCredentials warns about credentials kept as plain files on a machine
// that seals new ones, as on macOS before the sealed backend existed.
func (d *checkup) plainCredentials() {
	if keys.DefaultBackend() == "file" {
		return
	}
	plain := func(ref string) bool { k, err := gitref.ParseKeyRef(ref); return err == nil && k.Backend == "file" }
	if t := d.cfg.Token; t != nil && plain(t.Secret) {
		cmd := "login"
		if t.Source == "pat" {
			cmd = "install-pat"
		}
		d.warnf("the token is a plain file that secret scanners recognize. Seal it by setting it up again: sudo %s %s", system.Binary, cmd)
	}
	for _, k := range []struct {
		kind string
		key  *config.Key
	}{{"ssh", d.cfg.SSH}, {"signing", d.cfg.Signing}} {
		if k.key != nil && plain(k.key.Key) {
			d.warnf("the %s key is a plain file that secret scanners recognize. Seal it by making a new one: sudo %s %s-key remove, then %s-key create, and replace it on GitHub", k.kind, system.Binary, k.kind, k.kind)
		}
	}
	for _, a := range d.cfg.AWS {
		if plain(a.Secret) {
			d.warnf("AWS profile %s is a plain file that secret scanners recognize. Seal it by re-adding it: sudo %s aws add %s --role-arn %s", a.Name, system.Binary, a.Name, a.RoleARN)
		}
	}
}

// gits checks every git on PATH, and the usual macOS ones, since each may
// read its own system config.
func (d *checkup) gits() {
	if d.cfg.Token == nil && d.cfg.SSH == nil && d.cfg.Signing == nil {
		return
	}
	gits := findGits()
	if len(gits) == 0 {
		d.failf("install git", "there's no git on PATH")
		return
	}
	for _, git := range gits {
		out, _ := exec.Command(git, "config", "--system", "--get-all", "include.path").Output()
		if !strings.Contains("\n"+string(out), "\n"+system.GitConfig+"\n") {
			d.failf("sudo "+git+" config --system --add include.path "+system.GitConfig, "%s doesn't include %s", git, system.GitConfig)
			continue
		}
		d.okf("%s reads hallpass's config", git)
	}
}

// overrides checks what the user's git actually resolves, since a global or
// repo setting beats the system config hallpass writes.
func (d *checkup) overrides() {
	git, err := exec.LookPath("git")
	if err != nil {
		return
	}
	get := func(args ...string) (string, string) {
		if args[0] == "--get-urlmatch" {
			// --show-origin doesn't apply to URL matching.
			out, _ := exec.Command(git, append([]string{"config"}, args...)...).Output()
			return strings.TrimSpace(string(out)), "your git config"
		}
		out, _ := exec.Command(git, append([]string{"config", "--show-origin"}, args...)...).Output()
		origin, value, _ := strings.Cut(strings.TrimSpace(string(out)), "\t")
		return value, strings.TrimPrefix(origin, "file:")
	}
	expect := func(what, want, fix string, args ...string) {
		got, from := get(args...)
		if got == want {
			d.okf("%s comes from hallpass", what)
			return
		}
		d.failf(fix, "%s is %q from %s, not hallpass's %q", what, got, orNowhere(from), want)
	}
	if d.cfg.Token != nil || d.cfg.SSH != nil {
		const remote, want = "https://github.com/hallpass-doctor/check", "ssh://git@github.com/hallpass-doctor/check"
		out, _ := exec.Command(git, "ls-remote", "--get-url", remote).Output()
		if got := strings.TrimSpace(string(out)); got != want {
			d.failf("remove url.*.insteadOf entries for github.com from your own git config", "git rewrites %s to %s, not %s", remote, got, want)
		} else {
			d.okf("git sends github.com remotes to the broker")
		}
		expect("core.sshCommand", system.Binary+" ssh", "remove core.sshCommand from your own git config", "--get", "core.sshCommand")
		if d.cfg.SSH == nil {
			d.warnf("git goes over SSH only, and there's no SSH key, so the broker refuses git. Create one: sudo %s ssh-key create", system.Binary)
		}
		cmd := exec.Command(git, "credential", "fill")
		cmd.Stdin = strings.NewReader("protocol=https\nhost=github.com\npath=x/y\n\n")
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "SSH_ASKPASS=")
		out, _ = cmd.CombinedOutput()
		if strings.Contains(string(out), "password=") {
			d.failf("remove credential helpers for github.com from your own git config", "a credential helper other than hallpass's answers for github.com, so git could go around the broker")
		} else {
			d.okf("no other credential helper answers for github.com")
		}
	}
	if d.cfg.Signing != nil {
		fix := "move your own signing settings into a file only git personal loads; the hallpass-setup skill shows how"
		expect("user.signingkey", system.SigningPub, fix, "--get", "user.signingkey")
		expect("gpg.ssh.program", system.SignBinary, fix, "--get", "gpg.ssh.program")
	}
}

func (d *checkup) gh() {
	if d.cfg.Token == nil {
		return
	}
	if _, err := os.Stat(d.ghConfig + "/config.yml"); err != nil {
		d.failf("rerun sudo "+system.Binary+" install", "%s/config.yml is missing", d.ghConfig)
		return
	}
	if _, err := realGH(); err != nil {
		d.warnf("gh isn't on PATH, so hallpass gh has nothing to run")
	} else {
		d.okf("hallpass gh can run gh through the broker")
	}
	for _, v := range []string{"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN"} {
		if os.Getenv(v) != "" {
			d.warnf("%s is set. hallpass gh drops it, but plain gh would use it instead of the broker", v)
		}
	}
	if dir := os.Getenv("GH_CONFIG_DIR"); dir != "" && dir != d.ghConfig {
		d.warnf("GH_CONFIG_DIR is %s, so plain gh uses that config, not the broker", dir)
	}
}

func (d *checkup) signing() {
	if d.cfg.Signing == nil || d.st.Signing == nil {
		return
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		d.failf("install OpenSSH", "ssh-keygen isn't on PATH; git needs it to verify signatures")
	}
	b, err := os.ReadFile(system.SigningPub)
	if err != nil {
		d.failf("rerun sudo "+system.Binary+" install", "%s is missing", system.SigningPub)
		return
	}
	file, _, _, _, err1 := ssh.ParseAuthorizedKey(b)
	have, _, _, _, err2 := ssh.ParseAuthorizedKey([]byte(d.st.Signing.Public))
	if err1 != nil || err2 != nil || !bytes.Equal(file.Marshal(), have.Marshal()) {
		d.failf("rerun sudo "+system.Binary+" install", "%s isn't the broker's signing key", system.SigningPub)
		return
	}
	d.okf("git signs with the broker's key")
}

// aws checks that configured AWS profiles are wired to hallpass in ~/.aws/config
// and warns if environment credentials would override profile selection.
func (d *checkup) aws() {
	if len(d.cfg.AWS) == 0 {
		return
	}
	cfgPath := os.Getenv("AWS_CONFIG_FILE")
	if cfgPath == "" {
		if home, err := os.UserHomeDir(); err == nil {
			cfgPath = filepath.Join(home, ".aws", "config")
		}
	}
	procs := parseAWSConfigCredentialProcesses(cfgPath)
	for _, p := range d.cfg.AWS {
		want := system.Binary + " aws cred " + p.Name
		got := procs[p.Name]
		if got == want {
			d.okf("AWS profile %s uses hallpass", p.Name)
		} else {
			d.warnf("AWS profile %s isn't wired in %s; set credential_process = %s", p.Name, cfgPath, want)
		}
	}
	for _, v := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"} {
		if os.Getenv(v) != "" {
			d.warnf("%s is set and overrides AWS profile credential_process", v)
		}
	}
}

func parseAWSConfigCredentialProcesses(path string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	section := ""
	for line := range strings.SplitSeq(string(b), "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
			continue
		}
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			header := strings.TrimSpace(s[1 : len(s)-1])
			if name, ok := strings.CutPrefix(header, "profile "); ok {
				section = strings.TrimSpace(name)
			} else {
				section = header
			}
			continue
		}
		if section == "" {
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if ok && strings.TrimSpace(k) == "credential_process" {
			out[section] = strings.TrimSpace(v)
		}
	}
	return out
}

// otherCredentials names credentials agents could use to go around the
// broker. Hiding them is a sandbox's job, so these are warnings.
func (d *checkup) otherCredentials() {
	if s := os.Getenv("SSH_AUTH_SOCK"); s != "" {
		d.warnf("an SSH agent is reachable at %s. Agents can use its keys directly", s)
	}
	home, _ := os.UserHomeDir()
	if b, err := os.ReadFile(filepath.Join(home, ".config", "gh", "hosts.yml")); err == nil && bytes.Contains(b, []byte("oauth_token:")) {
		d.warnf("~/.config/gh/hosts.yml holds a gh login. Agents running plain gh use it")
	}
}

func findGits() []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		r, err := filepath.EvalSymlinks(p)
		if err != nil || seen[r] {
			return
		}
		if fi, err := os.Stat(r); err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
			return
		}
		seen[r] = true
		out = append(out, p)
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		add(filepath.Join(dir, "git"))
	}
	if runtime.GOOS == "darwin" {
		if exec.Command("xcode-select", "-p").Run() == nil {
			add("/usr/bin/git")
		}
		add("/opt/homebrew/bin/git")
		add("/usr/local/bin/git")
	}
	return out
}

func orNowhere(s string) string {
	if s == "" {
		return "nowhere"
	}
	return s
}

// fileHash is the SHA-256 of a file, or "" if it can't be read.
func fileHash(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
