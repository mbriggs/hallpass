package main

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/sshgate"
	"github.com/mbriggs/hallpass/internal/system"
)

const ledgerUsage = `usage:
  sudo hallpass ledger list OWNER/REPO
  sudo hallpass ledger add OWNER/REPO BRANCH COMMIT`

// ledger shows or extends the record of branches agents may update. Agents
// can update, force-push, or delete only branches they created, and only
// from the commit they last pushed. add lets them work on a branch while it
// points at COMMIT; the push refusal prints the command with the commit.
func ledger(profile string, args []string) error {
	if len(args) < 2 {
		return errors.New(ledgerUsage)
	}
	repo, err := gitref.ParseRepo(args[1])
	if err != nil {
		return err
	}
	path := config.StateDir() + "/branches.jsonl"
	if profile != "" {
		cfg, err := config.Load(config.Path)
		if err != nil {
			return err
		}
		if _, err := cfg.FindProfile(profile); err != nil {
			return err
		}
		// The broker makes this directory when it starts with the profile.
		path = profileState(config.StateDir(), profile) + "/branches.jsonl"
	}
	switch {
	case args[0] == "list" && len(args) == 2:
		if err := system.RequireRoot("ledger list"); err != nil {
			return err
		}
		branches := sshgate.OpenLedger(path).Branches(repo)
		for _, b := range slices.Sorted(maps.Keys(branches)) {
			tip := branches[b].String()
			if branches[b].IsZero() {
				tip = "(no commit recorded; agents can't update it)"
			}
			fmt.Println(b, tip)
		}
		return nil
	case args[0] == "add" && len(args) == 4:
		if err := system.RequireRoot("ledger add"); err != nil {
			return err
		}
		tip, err := gitref.ParseOID(args[3])
		if err != nil || tip.IsZero() {
			return fmt.Errorf("%q isn't a full commit hash", args[3])
		}
		if err := sshgate.OpenLedger(path).Record(repo, args[2], tip, "added by hand"); err != nil {
			return err
		}
		if err := ownByService(path); err != nil {
			return err
		}
		if err := system.Restart(); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Agents%s may now update and force-push %s in %s while it points at %s.\n", inProfile(profile), args[2], repo, tip.Short())
		return nil
	}
	return errors.New(ledgerUsage)
}
