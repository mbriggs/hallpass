package main

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/system"
)

const profileUsage = `usage:
  sudo hallpass profile add NAME --uid N [--uid N] [--signing] [--aws NAME] [--shared-uid]
  hallpass profile list
  sudo hallpass profile remove NAME

A profile is a policy with sockets of its own, for agents in a container or
under another user. It starts with no repos: allow some with
  sudo hallpass --profile NAME allow OWNER/REPO`

// takeProfile takes --profile NAME off the front of argv. The commands that
// edit a policy are handed the name. The ones that talk to the broker read it
// from HALLPASS_PROFILE, and so does the git that gh may run.
func takeProfile(argv []string) (profile string, rest []string, err error) {
	name, given := "", false
	switch {
	case argv[0] == "--profile" && len(argv) > 2:
		name, rest, given = argv[1], argv[2:], true
	case strings.HasPrefix(argv[0], "--profile=") && len(argv) > 1:
		name, rest, given = strings.TrimPrefix(argv[0], "--profile="), argv[1:], true
	case strings.HasPrefix(argv[0], "--profile"):
		return "", nil, errors.New("usage: hallpass --profile NAME COMMAND")
	}
	if !given {
		// A bad name in the environment must not mean the top level.
		_, err := config.ClientProfile()
		return "", argv, err
	}
	if err := config.CheckProfileName(name); err != nil {
		return "", nil, err
	}
	switch rest[0] {
	case "allow", "disallow", "policy", "ledger", "grant", "revoke", "collection":
		return name, rest, nil
	case "aws":
		// The keys behind AWS profiles are the machine's.
		if len(rest) > 1 && (rest[1] == "add" || rest[1] == "remove") {
			return "", nil, fmt.Errorf("hallpass aws %s doesn't take --profile. To choose a profile's AWS profiles, set aws for it in %s", rest[1], config.Path)
		}
		return name, rest, os.Setenv("HALLPASS_PROFILE", name)
	case "status", "doctor", "gh", "sign", "ssh":
		return name, rest, os.Setenv("HALLPASS_PROFILE", name)
	}
	return "", nil, fmt.Errorf("hallpass %s doesn't take --profile", rest[0])
}

// inProfile completes "Agents ..." in a message about a profile's policy.
func inProfile(profile string) string {
	if profile == "" {
		return ""
	}
	return " in profile " + profile
}

// command is hallpass's path for a suggested command on profile's policy.
func command(profile string) string {
	if profile == "" {
		return system.Binary
	}
	return system.Binary + " --profile " + profile
}

// commitRules saves cfg with the lists that cfg.Rules returned and a command
// changed.
func commitRules(cfg, rules *config.Config) error {
	if err := cfg.SetRules(rules); err != nil {
		return notWrittenError{err}
	}
	return commit(cfg)
}

func profileCmd(args []string) error {
	if len(args) == 0 {
		return errors.New(profileUsage)
	}
	switch args[0] {
	case "add":
		return profileAdd(args[1:])
	case "list":
		return profileList(args[1:])
	case "remove":
		return profileRemove(args[1:])
	}
	return errors.New(profileUsage)
}

// parseProfile reads profile add's arguments.
func parseProfile(args []string) (config.Profile, error) {
	var p config.Profile
	fs := flag.NewFlagSet("profile add", flag.ContinueOnError)
	fs.Func("uid", "a uid that may use the profile's sockets; repeat for more", func(s string) error {
		n, err := strconv.ParseUint(s, 10, 32)
		if err == nil {
			p.UIDs = append(p.UIDs, uint32(n))
		}
		return err
	})
	fs.Func("aws", "an AWS profile its agents may get sessions for; repeat for more", func(s string) error {
		p.AWS = append(p.AWS, s)
		return nil
	})
	fs.BoolVar(&p.Signing, "signing", false, "let its agents sign commits")
	fs.BoolVar(&p.SharedUID, "shared-uid", false, "accept a uid that another policy lists too")
	if err := fs.Parse(reorder(args, "--uid", "--aws")); err != nil {
		return p, err
	}
	if fs.NArg() != 1 || len(p.UIDs) == 0 {
		return p, errors.New(profileUsage)
	}
	p.Name = fs.Arg(0)
	return p, config.CheckProfileName(p.Name)
}

func profileAdd(args []string) error {
	p, err := parseProfile(args)
	if err != nil {
		return err
	}
	if err := system.RequireRoot("profile add"); err != nil {
		return err
	}
	cfg, err := config.Load(config.Path)
	if err != nil {
		return err
	}
	p.ID = rand.Text()
	cfg.Profiles = append(cfg.Profiles, p)
	if err := commit(cfg); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Added profile %s, with no repos yet. Its sockets are in %s.\n", p.Name, profileDir(p.Name))
	fmt.Fprintf(os.Stderr, "Next: sudo %s --profile %s allow OWNER/REPO\n", system.Binary, p.Name)
	return nil
}

func profileList(args []string) error {
	if len(args) > 0 {
		return errors.New(profileUsage)
	}
	cfg, err := config.Load(config.Path)
	if err != nil {
		return err
	}
	if len(cfg.Profiles) == 0 {
		fmt.Println("No profiles.")
		return nil
	}
	for _, p := range cfg.Profiles {
		repos := make([]string, len(p.Repos))
		for i, r := range p.Repos {
			repos[i] = r.Match
		}
		fmt.Printf("%s: uids %v, sockets in %s\n  repos: %s\n", p.Name, p.UIDs, profileDir(p.Name), orNone(repos))
		fmt.Printf("  signing: %s, aws: %s\n", onOff(p.Signing), orNone(p.AWS))
	}
	return nil
}

func profileRemove(args []string) error {
	if len(args) != 1 {
		return errors.New(profileUsage)
	}
	if err := system.RequireRoot("profile remove"); err != nil {
		return err
	}
	cfg, err := config.Load(config.Path)
	if err != nil {
		return err
	}
	if _, err := cfg.FindProfile(args[0]); err != nil {
		return err
	}
	cfg.Profiles = slices.DeleteFunc(cfg.Profiles, func(p config.Profile) bool { return p.Name == args[0] })
	cfg.Timed = slices.DeleteFunc(cfg.Timed, func(g config.TimedGrant) bool { return g.Profile == args[0] })
	if err := commit(cfg); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Removed profile %s. The broker deletes its sockets and its record of branches as it restarts.\n", args[0])
	return nil
}

func profileDir(name string) string { return config.ProfilesDir() + "/" + name }

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}
