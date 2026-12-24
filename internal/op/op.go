// Package op names the operations agents may do through the broker, so the
// config can turn each one on or off, for every repo or for one.
//
// Each name covers every way of doing the operation: a REST route, a
// GraphQL mutation, or a git push. Denying pr.merge refuses the merge
// endpoint and the mergePullRequest mutation alike.
//
// Hard denies, like secrets, settings, and workflow edits, have no name
// here, so no config can turn them on.
package op

import (
	"fmt"
	"slices"
)

// Op is one operation's config name.
type Op string

const (
	PushMine         Op = "push.mine"
	PushAny          Op = "push.any"
	PushRewrite      Op = "push.rewrite"
	PushDelete       Op = "push.delete"
	LabelCreate      Op = "label.create"
	Milestones       Op = "milestones"
	IssueOthers      Op = "issue.edit-others"
	PRCreate         Op = "pr.create"
	PREdit           Op = "pr.edit"
	PRReviewers      Op = "pr.request-review"
	IssueCreate      Op = "issue.create"
	IssueEdit        Op = "issue.edit"
	Assign           Op = "assign"
	Comment          Op = "comment"
	ReviewComment    Op = "review.comment"
	ReviewResolve    Op = "review.resolve"
	PushDefault      Op = "push.default"
	ReviewVerdict    Op = "review.verdict"
	PRMerge          Op = "pr.merge"
	Labels           Op = "labels"
	WorkflowRerun    Op = "workflow.rerun"
	WorkflowDispatch Op = "workflow.dispatch"
	StatusWrite      Op = "status.write"
	Anonymous        Op = "anonymous"
)

// Info describes an operation.
type Info struct {
	Op Op
	// On reports whether agents may do it when the config doesn't say.
	On bool
	// Does completes "agents may not ...", as in "agents may not merge PRs".
	Does string
	// Harm is what an agent working against the user could do with it. An
	// operation that could do none doesn't belong here: it needs no switch.
	Harm string
}

// All lists every operation, the ones on by default first.
var All = []Info{
	{Op: PRCreate, On: true, Does: "open PRs",
		Harm: "PRs show as yours, and in a public repo anyone can read them. Opening one can start workflows."},
	{Op: PREdit, On: true, Does: "edit, close, reopen, or change the draft state of your PRs",
		Harm: "Agents can close your PRs or rewrite what they say."},
	{Op: PRReviewers, On: true, Does: "request reviews on your PRs",
		Harm: "GitHub notifies each person asked."},
	{Op: IssueEdit, On: true, Does: "edit, close, or reopen your issues",
		Harm: "Agents can close your issues or rewrite what they say."},
	{Op: Comment, On: true, Does: "comment on PRs and issues, or edit your comments",
		Harm: "Comments show as yours and notify everyone on the thread."},
	{Op: ReviewComment, On: true, Does: "leave comment-only reviews and review comments",
		Harm: "Reviews show as yours and notify the PR's author."},
	// Anonymous reads go without the token, and git fetches without the
	// SSH key, so GitHub shows them only what anyone on the network could
	// fetch.
	{Op: Anonymous, On: true, Does: "read and git fetch, without a credential, what the allowlist and read tables don't cover",
		Harm: "Without a token it shows nothing private. It matters only where agents reach the network through hallpass alone, since then it's a way out."},

	{Op: PushMine, Does: "extend branches of your open PRs in this repo", Harm: "Agents can add commits to work you or a collaborator pushed, which can start the PR's workflows."},
	{Op: PushAny, Does: "extend any unprotected non-default branch", Harm: "Agents can add commits to anyone's branch, even one without a PR, which can start workflows."},
	{Op: PushRewrite, Does: "rewrite branches shared by push.mine or push.any", Harm: "A rewrite can discard commits."},
	{Op: PushDelete, Does: "delete branches shared by push.mine or push.any", Harm: "A deletion can discard work."},
	{Op: Milestones, Does: "create, edit or close milestones",
		Harm: "Agents can close or retitle milestones other people plan by."},
	{Op: LabelCreate, Does: "create labels",
		Harm: "Creating a label can start a workflow, and anyone who can see the repo can read its name. Applying one needs labels."},
	{Op: IssueOthers, Does: "edit and close other people's issues", Harm: "Agents can close or rewrite issues other people opened. It needs issue.edit too, and doesn't cover PRs or comments."},
	{Op: IssueCreate, Does: "open issues",
		Harm: "Issues show as yours, and in a public repo anyone can read them."},
	{Op: Assign, Does: "assign people to your PRs and issues",
		Harm: "GitHub notifies each person assigned."},
	{Op: PushDefault, Does: "push the default branch",
		Harm: "Agents can also force-push it. hallpass can't tell a force push from a fast-forward, so turn on GitHub's branch protection if its history matters."},
	{Op: ReviewVerdict, Does: "approve PRs or request changes",
		Harm: "An approval or change request through hallpass counts as yours. GitHub doesn't let you approve your own PRs, so this approves other people's, and a change request can block a PR until you dismiss it."},
	{Op: ReviewResolve, Does: "resolve or reopen review threads",
		Harm: "Where a repo requires conversations to be resolved before a merge, agents can clear a reviewer's objection without the reviewer agreeing."},
	{Op: PRMerge, Does: "merge PRs, add them to the merge queue, or turn auto-merge on or off",
		Harm: "Agents can merge any PR GitHub lets you merge, including their own, with nobody reviewing it. Auto-merge merges once checks pass."},
	{Op: Labels, Does: "add or remove labels",
		Harm: "Some repos treat labels like automerge or safe-to-test as approvals."},
	{Op: WorkflowRerun, Does: "rerun workflow runs and jobs",
		Harm: "A rerun gets the same secrets the run had."},
	{Op: WorkflowDispatch, Does: "dispatch workflows",
		Harm: "Agents choose the ref and inputs. A dispatched workflow, often a deploy, runs that ref's code with the workflow's secrets."},
	{Op: StatusWrite, Does: "set commit statuses",
		Harm: "Agents can report any status context as passing, including one branch protection requires, so a PR can look green and become mergeable without the real check having run."},
}

// Lookup finds an operation by name.
func Lookup(name string) (Info, bool) {
	i := slices.IndexFunc(All, func(i Info) bool { return string(i.Op) == name })
	if i < 0 {
		return Info{}, false
	}
	return All[i], true
}

// Set is a compact immutable bitset of operations agents may do in one repo.
type Set uint32

var (
	bitIndex   = map[Op]uint32{}
	defaultSet Set
)

func init() {
	if len(All) > 32 {
		panic("op.Set bitset capacity exceeded")
	}
	for i, info := range All {
		bit := uint32(1) << i
		bitIndex[info.Op] = bit
		if info.On {
			defaultSet |= Set(bit)
		}
	}
}

// Defaults is the set when the config says nothing.
func Defaults() Set { return defaultSet }

// Pushes is the set of operations that decide what a push may do.
func Pushes() Set { return Of(PushMine, PushAny, PushRewrite, PushDelete, PushDefault) }

// Of builds a Set containing each known operation in ops.
func Of(ops ...Op) Set {
	var s Set
	for _, o := range ops {
		s = s.With(o)
	}
	return s
}

// Has reports whether s includes o. Unknown operations always return false.
func (s Set) Has(o Op) bool {
	bit, ok := bitIndex[o]
	return ok && uint32(s)&bit != 0
}

// With returns s with o added. Unknown operations leave s unchanged.
func (s Set) With(o Op) Set {
	if bit, ok := bitIndex[o]; ok {
		return s | Set(bit)
	}
	return s
}

// Without returns s with o removed.
func (s Set) Without(o Op) Set {
	if bit, ok := bitIndex[o]; ok {
		return s &^ Set(bit)
	}
	return s
}

// Check refuses the first operation in need that have lacks, with the
// command that would allow it in repo.
func Check(need []Op, have Set, repo string) error {
	for _, o := range need {
		info, known := Lookup(string(o))
		if !known {
			return fmt.Errorf("hallpass has no operation named %q, so it refuses this request", o)
		}
		if !have.Has(o) {
			return fmt.Errorf("agents may not %s in %s. To allow it: sudo /opt/hallpass/bin/hallpass policy allow %s --repo %s", info.Does, repo, o, repo)
		}
	}
	return nil
}
