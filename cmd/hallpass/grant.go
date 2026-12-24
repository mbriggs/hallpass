package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/op"
	"github.com/mbriggs/hallpass/internal/system"
)

const grantUsage = `usage:
  sudo hallpass grant OWNER/REPO NAME... --for 2h
  sudo hallpass revoke OWNER/REPO [NAME...]
  sudo hallpass --profile NAME grant|revoke ...

A grant allows operations, like pr.merge, or reads, like read:environments, in
one repo that's already in the allowlist, for up to 7 days. hallpass status
lists the ones in force. A deny in the policy still holds.`

// parseGrant reads OWNER/REPO NAME... and the grant's --for.
func parseGrant(args []string) (config.TimedGrant, time.Duration, error) {
	var g config.TimedGrant
	fs := flag.NewFlagSet("grant", flag.ContinueOnError)
	fs.SetOutput(io.Discard) // main prints the error
	last := time.Duration(0)
	fs.Func("for", "", func(s string) (err error) {
		last, err = parseSpan(s)
		return err
	})
	if err := fs.Parse(reorder(args, "--for")); err != nil {
		return g, 0, fmt.Errorf("%w\n%s", err, grantUsage)
	}
	if fs.NArg() < 1 {
		return g, 0, errors.New(grantUsage)
	}
	repo, err := gitref.ParseRepo(strings.TrimPrefix(strings.TrimPrefix(fs.Arg(0), "https://github.com/"), "github.com/"))
	if err != nil {
		return g, 0, err
	}
	g.Repo = repo.String()
	for _, name := range fs.Args()[1:] {
		g.Allow = append(g.Allow, config.Grant(name))
	}
	return g, last, nil
}

// parseSpan reads a length of time like 30m, 2h, or 3d.
func parseSpan(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseUint(days, 10, 8)
		if err != nil {
			return 0, fmt.Errorf("%q isn't a length of time like 30m, 2h, or 3d", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

func grantCmd(profile string, args []string) error {
	g, last, err := parseGrant(args)
	if err != nil {
		return err
	}
	if last <= 0 || len(g.Allow) == 0 {
		return errors.New(grantUsage)
	}
	if err := system.RequireRoot("grant"); err != nil {
		return err
	}
	cfg, err := config.Load(config.Path)
	if err != nil {
		return err
	}
	now := time.Now()
	g.Profile = profile
	g.Expires = now.Add(last).UTC().Truncate(time.Second)
	if err := cfg.AddTimed(g, now); err != nil {
		return err
	}
	if err := commit(cfg); err != nil {
		return err
	}
	for _, x := range g.Allow {
		fmt.Fprintf(os.Stderr, "Until %s, agents%s may %s in %s.\n", g.Expires.Local().Format("2006-01-02 15:04"), inProfile(profile), describe(x), g.Repo)
		if o, ok := x.Op(); ok {
			if info, _ := op.Lookup(string(o)); info.Harm != "" {
				fmt.Fprintln(os.Stderr, "  "+info.Harm)
			}
		} else {
			fmt.Fprintln(os.Stderr, "  A deny in the policy that covers part of this still holds.")
		}
	}
	return nil
}

func revokeCmd(profile string, args []string) error {
	g, _, err := parseGrant(args)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "-") }) {
		return errors.New(grantUsage)
	}
	if err := system.RequireRoot("revoke"); err != nil {
		return err
	}
	cfg, err := config.Load(config.Path)
	if err != nil {
		return err
	}
	if !cfg.RemoveTimed(profile, g.Repo, g.Allow) {
		return fmt.Errorf("no temporary grant for %s%s matches. %s status lists them", g.Repo, inProfile(profile), command(profile))
	}
	if err := commit(cfg); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Ended it. %s policy show %s lists what still applies.\n", command(profile), g.Repo)
	return nil
}
