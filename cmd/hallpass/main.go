// Command hallpass lets coding agents use git and gh on GitHub without ever
// holding a credential. A broker running as its own user holds a GitHub
// token, an SSH key, and a signing key, each optional, and uses them itself
// for requests its policy allows.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/mbriggs/hallpass/internal/client"
	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/system"
	"github.com/mbriggs/hallpass/internal/wire"
)

var version = "dev"

const usage = `hallpass: brokered GitHub credentials for coding agents

Setup, as root through /opt/hallpass/bin/hallpass. Each credential is
optional; set up the ones you want:
  sudo ./hallpass install              install into /opt/hallpass, start the broker
  sudo hallpass login                  get a GitHub token by device login, for gh
  sudo hallpass install-pat            or paste a classic PAT with only the repo scope
  sudo hallpass ssh-key create         make the SSH key, for git
  sudo hallpass signing-key create     make the signing key, for signed commits
  sudo hallpass aws add NAME --role-arn ARN [--region us-east-1] [--duration 15m]
                                       seal an IAM user key for short-lived STS sessions
  sudo hallpass allow OWNER/REPO       let agents use a repo; OWNER/* for all of an owner's
  hallpass status --check              confirm the broker's credentials with GitHub and AWS
  hallpass app                         open the Mac app: see the policy, edit collections
  hallpass doctor                      check this machine's git, gh, signing, and AWS setup
  hallpass skills                      install or update the agent skills; install offers this

Daily use. git and AWS SDKs call these for you:
  hallpass gh ARGS...                  run gh through the broker
  hallpass gh-shim [--remove] [DIR]    write DIR/gh, a script that runs hallpass gh,
                                       for tools that run gh by name; DIR defaults
                                       to ~/.local/bin
  hallpass aws cred NAME               print short-lived AWS credential_process JSON
  hallpass aws list                    list configured AWS profiles
  git personal ARGS...                 run git with your own credentials instead

Maintenance, as root:
  allow OWNER/REPO [--read]
  disallow OWNER/REPO
  policy allow|deny|reset OP... [--repo OWNER/REPO]
                                       change what agents may do, everywhere or in one repo
  policy show [OWNER/REPO]             list the operations and what's in effect
  collection add|remove NAME | collection list
  collection allow|deny|reset NAME OP... | collection protect|unprotect NAME PATH...
                                       keep a policy that many repos can use
  collection use|drop NAME OWNER/REPO...
                                       put it on repos, or take it off
  apply PLAN [--dry-run] [--json]      review and make the changes the Mac app planned
  config                               print the config and what it comes to, as JSON
  grant OWNER/REPO OP... --for 2h      allow something in one repo for a while
  revoke OWNER/REPO [OP...]            end a temporary grant early
  ledger add OWNER/REPO BRANCH COMMIT  let agents update a branch they didn't create, at COMMIT
  ledger list OWNER/REPO               list the branches agents may update
  profile add NAME --uid N [--signing] [--aws NAME] [--shared-uid]
                                       give some agents a policy and sockets of their own,
                                       like those in a container
  profile list | profile remove NAME
  --profile NAME COMMAND               run allow, disallow, policy, grant, revoke,
                                       ledger, or collection use|drop on a profile,
                                       or gh, status, doctor, or aws through its sockets
  log [--refused] [--repo OWNER/REPO] [--since 2h] [--summary] [--all] [--color WHEN]
                                       what agents asked for and what was refused,
                                       routine status checks hidden; --all shows them.
                                       --summary counts refusals by repo and reason
  ssh-key remove | signing-key remove | aws remove NAME | logout
  uninstall [--purge]
  serve                                the broker itself; systemd or launchd runs it
`

func main() {
	// git runs gpg.ssh.program without arguments of its own, so signing has
	// its own name: a link to this binary.
	if filepath.Base(os.Args[0]) == "hallpass-sign" {
		// A bad profile name must not mean the top level, which may sign.
		_, err := config.ClientProfile()
		if err == nil {
			err = signCmd(os.Args[1:])
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "hallpass:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	profile, argv, err := takeProfile(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "hallpass:", err)
		os.Exit(2)
	}
	cmd, args := argv[0], argv[1:]
	switch cmd {
	case "serve":
		err = serve(args)
	case "install":
		err = install(args)
	case "uninstall":
		err = uninstall(args)
	case "login":
		err = login(args)
	case "install-pat":
		err = installPAT(args)
	case "logout":
		err = logout(args)
	case "ssh-key":
		err = keyCommand("ssh", args)
	case "signing-key":
		err = keyCommand("signing", args)
	case "aws":
		err = awsCmd(args)
	case "allow":
		err = allow(profile, args)
	case "disallow":
		err = disallow(profile, args)
	case "policy":
		err = policyCmd(profile, args)
	case "collection":
		err = collectionCmd(profile, args)
	case "apply":
		err = applyCmd(args)
	case "config":
		err = configCmd(args)
	case "app":
		err = system.OpenApp()
	case "grant":
		err = grantCmd(profile, args)
	case "revoke":
		err = revokeCmd(profile, args)
	case "profile":
		err = profileCmd(args)
	case "status":
		err = status(args)
	case "doctor":
		err = doctor(args)
	case "ledger":
		err = ledger(profile, args)
	case "log":
		err = logCmd(args)
	case "skills":
		err = skillsCmd(args)
	case "gh":
		err = gh(args)
	case "gh-shim":
		err = ghShimCmd(args)
	case "sign":
		err = signCmd(args)
	case "ssh":
		err = sshCmd(args)
	case "credential":
		op := ""
		if len(args) > 0 {
			op = args[0]
		}
		err = client.Credential(op, os.Stdin, os.Stdout, os.Stderr)
	case "version", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "hallpass: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			os.Exit(ee.ExitCode())
		}
		if code, ok := errors.AsType[exitStatusError](err); ok {
			os.Exit(int(code))
		}
		fmt.Fprintln(os.Stderr, "hallpass:", err)
		os.Exit(1)
	}
}

// exitStatusError makes hallpass exit with a status a remote command gave,
// without printing anything: the command already wrote its own message.
type exitStatusError int

func (e exitStatusError) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

func install(args []string) error {
	if err := system.RequireRoot("install"); err != nil {
		return err
	}
	cfg, err := config.Load(config.Path)
	if err != nil {
		return err
	}
	if len(cfg.UIDs) == 0 {
		uid, err := system.InvokingUID()
		if err != nil {
			return err
		}
		cfg.UIDs = []uint32{uid}
		cfg.ProtectedBranches = []string{"main", "master", "release/*", "production"}
		if err := cfg.Write(config.Path); err != nil {
			return err
		}
	}
	if err := cfg.Publish(config.Path, func() error { return system.Install(cfg) }); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Installed %s and started the broker.\n", system.Binary)
	if uid, err := system.InvokingUID(); err == nil {
		// The broker works without the app, and its config lock is free by now.
		if err := system.InstallApp(uid); err != nil {
			fmt.Fprintln(os.Stderr, "hallpass: couldn't install the Mac app, so any earlier one stays:", err)
		}
		if err := offerSkills(uid); err != nil {
			fmt.Fprintln(os.Stderr, "hallpass: skills:", err)
		}
	}
	if cfg.Token == nil && cfg.SSH == nil && cfg.Signing == nil && len(cfg.AWS) == 0 {
		fmt.Fprintf(os.Stderr, "Next, set up the credentials you want. See: %s help\n", system.Binary)
	}
	return nil
}

func uninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	purge := fs.Bool("purge", false, "also revoke the token and delete the credentials and config")
	fs.Parse(args)
	if err := system.RequireRoot("uninstall"); err != nil {
		return err
	}
	cfg, _ := config.Load(config.Path)
	if *purge && cfg != nil && cfg.Token != nil {
		revokeStored(cfg.Token)
	}
	if err := system.Uninstall(*purge); err != nil {
		return err
	}
	if *purge && cfg != nil && (cfg.SSH != nil || cfg.Signing != nil) {
		fmt.Fprintln(os.Stderr, "Delete hallpass's keys from https://github.com/settings/keys too.")
	}
	if *purge && cfg != nil && len(cfg.AWS) > 0 {
		fmt.Fprintln(os.Stderr, "Delete or rotate hallpass's AWS IAM user access keys in AWS too.")
	}
	return nil
}

func status(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	check := fs.Bool("check", false, "also confirm the credentials with GitHub")
	asJSON := fs.Bool("json", false, "print JSON")
	fs.Parse(args)

	socket := config.Socket("hallpass")
	resp, err := client.Ask(socket, wire.Request{Op: "status", Check: *check})
	if err != nil {
		return err
	}
	st := resp.Status
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}
	var failed []string
	fmt.Printf("broker:   running at %s\n", socket)
	if st.Profile != "" {
		fmt.Printf("profile:  %s\n", st.Profile)
	}
	line := func(name string, c *wire.CredStatus, describe func(*wire.CredStatus) string) {
		switch {
		case c == nil:
			fmt.Printf("%-9s none\n", name+":")
		case c.Problem != "":
			fmt.Printf("%-9s BROKEN: %s\n", name+":", c.Problem)
			failed = append(failed, name)
		case c.CheckError != "":
			fmt.Printf("%-9s %s\n          check FAILED: %s\n", name+":", describe(c), c.CheckError)
			failed = append(failed, name)
		default:
			fmt.Printf("%-9s %s\n", name+":", describe(c))
		}
	}
	line("token", st.Token, func(c *wire.CredStatus) string {
		s := fmt.Sprintf("%s for %s", map[string]string{"pat": "classic PAT", "login": "device login"}[c.Source], c.Login)
		if !c.Expires.IsZero() {
			days := int(time.Until(c.Expires).Hours() / 24)
			s += fmt.Sprintf(", expires %s (%d days)", c.Expires.Format("2006-01-02"), days)
			if days < 14 {
				s += ". Renew it soon: sudo " + system.Binary + " install-pat"
			}
		} else if !c.Created.IsZero() {
			days := int(time.Since(c.Created).Hours() / 24)
			s += fmt.Sprintf(", %d days old, doesn't expire", days)
			if days > 90 {
				s += ". Consider renewing: sudo " + system.Binary + " login"
			}
		}
		return s
	})
	line("ssh", st.SSH, func(c *wire.CredStatus) string {
		if c.Login != "" {
			return c.Public + "\n          GitHub accepts it for " + c.Login + " at " + c.Addr
		}
		return c.Public
	})
	line("signing", st.Signing, func(c *wire.CredStatus) string { return c.Public })
	if len(st.AWS) == 0 {
		fmt.Printf("aws:      none\n")
	} else {
		for i, a := range st.AWS {
			label := "aws:"
			if i > 0 {
				label = ""
			}
			switch {
			case a.Problem != "":
				fmt.Printf("%-9s %s BROKEN: %s\n", label, a.Name, a.Problem)
				failed = append(failed, "aws:"+a.Name)
			case a.CheckError != "":
				fmt.Printf("%-9s %s (%s, %s, %s)\n          check FAILED: %s\n", label, a.Name, a.RoleARN, a.Region, a.Duration, a.CheckError)
				failed = append(failed, "aws:"+a.Name)
			case a.AssumedARN != "":
				fmt.Printf("%-9s %s (%s, %s, %s)\n          AWS accepts it as %s\n", label, a.Name, a.RoleARN, a.Region, a.Duration, a.AssumedARN)
			default:
				fmt.Printf("%-9s %s (%s, %s, %s)\n", label, a.Name, a.RoleARN, a.Region, a.Duration)
			}
		}
	}
	if len(st.Repos) == 0 {
		fmt.Printf("repos:    none allowed yet. Add some: sudo %s allow OWNER/REPO\n", command(st.Profile))
	} else {
		fmt.Printf("repos:    %s\n", strings.Join(st.Repos, ", "))
	}
	if st.Policy != "" {
		fmt.Printf("policy:   %s\n", st.Policy)
	}
	for i, g := range st.Grants {
		label := "grants:"
		if i > 0 {
			label = ""
		}
		fmt.Printf("%-9s %s\n", label, g)
	}
	fmt.Printf("audit:    %s\n", system.LogHint())
	if len(failed) > 0 {
		return fmt.Errorf("not working: %s", strings.Join(failed, ", "))
	}
	return nil
}
