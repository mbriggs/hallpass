package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/gitpolicy"
	"github.com/mbriggs/hallpass/internal/op"
	"github.com/mbriggs/hallpass/internal/system"
)

const applyUsage = `usage:
  sudo hallpass apply PLAN
  hallpass apply --dry-run [--json] PLAN
PLAN is a file the Mac app wrote, or - for stdin with --dry-run.`

func applyCmd(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ExitOnError)
	dry := fs.Bool("dry-run", false, "show what would change, and change nothing")
	asJSON := fs.Bool("json", false, "with --dry-run, print JSON")
	fs.Parse(reorder(args))
	if fs.NArg() != 1 || (*asJSON && !*dry) || (fs.Arg(0) == "-" && !*dry) {
		return errors.New(applyUsage)
	}
	if !*dry {
		if err := system.RequireRoot("apply"); err != nil {
			return err
		}
	}
	// Read once: agents can write to the file, and what's reviewed has to be
	// what's applied.
	plan, err := readPlan(fs.Arg(0))
	if err != nil {
		return err
	}
	cfg, err := config.Load(config.Path)
	if err != nil {
		return err
	}
	if !*dry {
		return applyPlan(cfg, plan)
	}
	after, err := plan.Apply(cfg)
	if err != nil {
		return err
	}
	if *asJSON {
		changes, err := config.Diff(cfg, after, gitpolicy.GuardedPaths())
		if err != nil {
			return err
		}
		if changes == nil {
			changes = []config.Change{}
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"edits": list(editLines(cfg, after)), "changes": changes})
	}
	text, err := review(cfg, after)
	if err != nil {
		return err
	}
	fmt.Print(text)
	return nil
}

func readPlan(path string) (*config.Plan, error) {
	in := io.Reader(os.Stdin)
	if path != "-" {
		// Without O_NONBLOCK, opening a FIFO put at path would hang.
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s isn't a file", plain(path))
		}
		in = f
	}
	b, err := io.ReadAll(io.LimitReader(in, config.MaxPlan+1))
	if err != nil {
		return nil, err
	}
	return config.ParsePlan(b)
}

// applyPlan shows what plan does to cfg, asks, and saves it.
//
// Agents run as the user, so they could change a plan before root reads it, or
// put another in its place. What's shown comes from the plan root holds, and
// goes to the terminal itself, where a redirect can't hide it.
func applyPlan(cfg *config.Config, plan *config.Plan) error {
	after, err := plan.Apply(cfg)
	if err != nil {
		return err
	}
	text, err := review(cfg, after)
	if err != nil {
		return err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("this shows what changes and asks before it changes anything, so run it in a terminal")
	}
	defer tty.Close()
	fmt.Fprint(tty, text+"\nMake these changes? [y/N] ")
	if !saidYes(tty) {
		return errors.New("nothing changed")
	}
	if err := commit(after); err != nil {
		return err
	}
	fmt.Fprintln(tty, "Saved. The broker uses it once it restarts, which takes a moment.")
	return nil
}

func saidYes(r io.Reader) bool {
	line, _ := bufio.NewReader(r).ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}

// review describes the edit from before to after: what each collection holds
// now, which entries use what, and what agents gain and lose in each repo.
func review(before, after *config.Config) (string, error) {
	edits := editLines(before, after)
	if len(edits) == 0 {
		return "This changes nothing.\n", nil
	}
	var b strings.Builder
	b.WriteString(strings.Join(edits, "\n") + "\n")
	changes, err := config.Diff(before, after, gitpolicy.GuardedPaths())
	if err != nil {
		return "", err
	}
	if len(changes) == 0 {
		b.WriteString("\nWhat agents may do stays the same in every repo.\n")
		return b.String(), nil
	}
	b.WriteString("\nWhat agents may do changes in:\n")
	for _, ch := range changes {
		reviewChange(&b, ch)
	}
	b.WriteString("\n" + widening(changes) + "\n")
	return b.String(), nil
}

// widening sums up what agents gain and where. It goes last, beside the prompt,
// because a long plan scrolls the rest away and could be written to do that.
func widening(changes []config.Change) string {
	var lines []string
	for _, ch := range changes {
		var gains []string
		for _, o := range ch.Gains {
			gains = append(gains, string(o))
		}
		for _, s := range ch.ReadsAdded {
			if strings.HasPrefix(s, "allow ") {
				gains = append(gains, plain(s))
			}
		}
		for _, s := range ch.ReadsRemoved {
			if strings.HasPrefix(s, "deny ") {
				gains = append(gains, "no "+plain(s))
			}
		}
		for _, p := range ch.Unprotects {
			gains = append(gains, "changes to "+plain(p))
		}
		if len(gains) > 0 {
			lines = append(lines, "  "+entryName(ch)+": "+strings.Join(gains, ", "))
		}
	}
	if len(lines) == 0 {
		return "Agents gain nothing."
	}
	return "AGENTS GAIN:\n" + strings.Join(lines, "\n") + fmt.Sprintf("\n%d in all.", len(lines))
}

// entryName names a change's entry, and when it holds if that isn't from now on.
func entryName(ch config.Change) string {
	where := config.Use{Profile: ch.Profile, Match: ch.Match}.String()
	switch ch.When {
	case config.UntilGrantsEnd:
		where += ", until its temporary grants end"
	case config.AfterGrantsEnd:
		where += ", once its temporary grants end"
	}
	return where
}

// editLines lists what an edit writes to the config, in the words that both the
// terminal and the Mac app show, so the user can compare them.
func editLines(before, after *config.Config) []string {
	var b strings.Builder
	reviewCollections(&b, before, after)
	reviewUses(&b, before, after)
	if b.Len() == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
}

func reviewCollections(b *strings.Builder, before, after *config.Config) {
	for _, x := range after.Collections {
		old, err := before.FindCollection(x.Name)
		var was []string
		if err == nil {
			was = contents(*old)
		}
		now := contents(x)
		if err != nil {
			fmt.Fprintf(b, "New collection %s:%s\n", x.Name, plain(orNothing(now)))
			continue
		}
		var diff []string
		for _, s := range now {
			if !slices.Contains(was, s) {
				diff = append(diff, "+ "+s)
			}
		}
		for _, s := range was {
			if !slices.Contains(now, s) {
				diff = append(diff, "- "+s)
			}
		}
		if len(diff) > 0 {
			fmt.Fprintf(b, "Collection %s:\n", x.Name)
			for _, s := range diff {
				fmt.Fprintf(b, "  %s\n", plain(s))
			}
		}
	}
	for _, x := range before.Collections {
		if _, err := after.FindCollection(x.Name); err != nil {
			fmt.Fprintf(b, "Removes collection %s\n", x.Name)
		}
	}
}

func reviewUses(b *strings.Builder, before, after *config.Config) {
	was, now := collectionsByEntry(before), collectionsByEntry(after)
	for _, e := range now {
		i := slices.IndexFunc(was, func(o config.PlanEntry) bool { return o.Use == e.Use })
		if i >= 0 && slices.Equal(was[i].Collections, e.Collections) {
			continue
		}
		fmt.Fprintf(b, "%s will use: %s\n", e.Use, orNone(e.Collections))
	}
}

func collectionsByEntry(c *config.Config) []config.PlanEntry {
	var out []config.PlanEntry
	add := func(profile string, repos []config.Repo) {
		for _, r := range repos {
			out = append(out, config.PlanEntry{Profile: profile, Match: r.Match, Collections: r.Collections})
		}
	}
	add("", c.Repos)
	for _, p := range c.Profiles {
		add(p.Name, p.Repos)
	}
	return out
}

func reviewChange(b *strings.Builder, ch config.Change) {
	where := entryName(ch)
	if strings.HasSuffix(ch.Match, "/*") {
		where += ", every current and future repo without an entry of its own"
	}
	fmt.Fprintf(b, "\n  %s\n", where)
	for _, o := range ch.Gains {
		info, _ := op.Lookup(string(o))
		fmt.Fprintf(b, "    + may %s (%s)\n", info.Does, o)
		if info.Harm != "" {
			fmt.Fprintf(b, "        %s\n", info.Harm)
		}
	}
	for _, o := range ch.Loses {
		info, _ := op.Lookup(string(o))
		fmt.Fprintf(b, "    - may no longer %s (%s)\n", info.Does, o)
	}
	for _, l := range []struct {
		says  string
		items []string
	}{
		{"+ now set:", ch.ReadsAdded},
		{"- no longer set:", ch.ReadsRemoved},
		{"+ no longer protected:", ch.Unprotects},
		{"- now protected from pushes:", ch.Protects},
	} {
		for _, s := range l.items {
			fmt.Fprintf(b, "    %s %s\n", l.says, plain(s))
		}
	}
}

// plain quotes s when it holds something a terminal wouldn't show as it is,
// like a character that reverses the text after it.
func plain(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return strconv.QuoteToASCII(s)
	}
	return s
}
