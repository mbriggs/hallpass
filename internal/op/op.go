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

import "slices"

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
	// Warn, when set, is what the user should know before allowing it.
	Warn string
}

// All lists every operation, the ones on by default first.
var All = []Info{
	{Op: PRCreate, On: true, Does: "open PRs"},
	{Op: PREdit, On: true, Does: "edit, close, reopen, or change the draft state of your PRs"},
	{Op: PRReviewers, On: true, Does: "request reviews on your PRs"},
	{Op: IssueEdit, On: true, Does: "edit, close, or reopen your issues"},
	{Op: Comment, On: true, Does: "comment on PRs and issues, or edit your comments"},
	{Op: ReviewComment, On: true, Does: "leave comment-only reviews and review comments"},
	// Anonymous reads go without the token, and git fetches without the
	// SSH key, so GitHub shows them only what anyone on the network could
	// fetch.
	{Op: Anonymous, On: true, Does: "read and git fetch, without a credential, what the allowlist and read tables don't cover"},

	{Op: PushMine, Does: "extend branches of your open PRs in this repo", Warn: "A collaborator may also have committed to your PR."},
	{Op: PushAny, Does: "extend any unprotected non-default branch", Warn: "Includes other people's branches, even without a PR."},
	{Op: PushRewrite, Does: "rewrite branches shared by push.mine or push.any", Warn: "A rewrite can discard commits."},
	{Op: PushDelete, Does: "delete branches shared by push.mine or push.any", Warn: "A deletion can discard work."},
	{Op: LabelCreate, Does: "create labels"},
	{Op: Milestones, Does: "create, edit or close milestones"},
	{Op: IssueOthers, Does: "edit and close other people's issues", Warn: "Requires issue.edit and does not cover PRs or comments."},
	{Op: IssueCreate, Does: "open issues",
		Warn: "Issues show as yours, and in a public repo anyone can read them."},
	{Op: Assign, Does: "assign people to your PRs and issues",
		Warn: "GitHub notifies each person assigned."},
	{Op: PushDefault, Does: "push the default branch",
		Warn: "Agents can also force-push it. hallpass can't tell a force push from a fast-forward, so turn on GitHub's branch protection if its history matters."},
	{Op: ReviewVerdict, Does: "approve PRs or request changes",
		Warn: "An approval or change request through hallpass counts as yours. GitHub doesn't let you approve your own PRs, so this approves other people's, and a change request can block a PR until you dismiss it."},
	{Op: PRMerge, Does: "merge PRs, add them to the merge queue, or turn auto-merge on or off",
		Warn: "Agents can merge any PR GitHub lets you merge, including their own, with nobody reviewing it. Auto-merge merges once checks pass."},
	{Op: Labels, Does: "add or remove labels",
		Warn: "Some repos treat labels like automerge or safe-to-test as approvals."},
	{Op: WorkflowRerun, Does: "rerun workflow runs and jobs",
		Warn: "A rerun gets the same secrets the run had."},
	{Op: WorkflowDispatch, Does: "dispatch workflows",
		Warn: "Agents choose the ref and inputs. A dispatched workflow, often a deploy, runs that ref's code with the workflow's secrets."},
	{Op: StatusWrite, Does: "set commit statuses",
		Warn: "Agents can report any status context as passing, including one branch protection requires, so a PR can look green and become mergeable without the real check having run."},
}

// Lookup finds an operation by name.
func Lookup(name string) (Info, bool) {
	i := slices.IndexFunc(All, func(i Info) bool { return string(i.Op) == name })
	if i < 0 {
		return Info{}, false
	}
	return All[i], true
}

// Set is the operations agents may do in one repo.
type Set map[Op]bool

// Defaults is the set when the config says nothing.
func Defaults() Set {
	s := Set{}
	for _, i := range All {
		if i.On {
			s[i.Op] = true
		}
	}
	return s
}

func (s Set) Has(o Op) bool { return s[o] }
