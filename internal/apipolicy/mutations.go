package apipolicy

import (
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"

	"github.com/mbriggs/hallpass/internal/op"
)

func (w *walker) mutationRoot(set ast.SelectionSet) error {
	return w.eachField(set, 0, func(f *ast.Field) error {
		w.g.Fields = append(w.g.Fields, f.Name)
		m, ok := mutations[f.Name]
		if !ok {
			return errorf("hallpass doesn't allow the GraphQL mutation %s", f.Name)
		}
		input, _ := f.ArgumentMap(w.vars)["input"].(map[string]any)
		if input == nil {
			return errorf("%s needs an input", f.Name)
		}
		var ops []op.Op
		if m.op != "" {
			ops = append(ops, m.op)
		}
		for k, v := range input {
			if slices.Contains(m.emptyFields, k) && isEmptyList(v) {
				continue
			}
			if o, ok := m.opFields[k]; ok {
				ops = append(ops, o)
				continue
			}
			if !slices.Contains(m.fields, k) && k != "clientMutationId" {
				return errorf("hallpass doesn't allow %s with %s", f.Name, k)
			}
		}
		if m.check != nil {
			o, err := m.check(input)
			if err != nil {
				return err
			}
			if o != "" {
				ops = append(ops, o)
			}
		}
		bound := false
		for _, b := range m.binds {
			id, ok := input[b.field].(string)
			if !ok {
				continue
			}
			bound = true
			w.g.Nodes = append(w.g.Nodes, NodeUse{ID: id, Types: b.types, Write: true, Ops: ops, Authored: b.authored, Where: f.Name + "." + b.field})
		}
		if !bound {
			return errorf("%s doesn't name what it changes", f.Name)
		}
		// Every string, including review threads' bodies, since bots act on
		// review comments too.
		if err := checkStrings(input); err != nil {
			return err
		}
		// The payload is a read of what the mutation changed.
		return w.selections(f, full, 1)
	})
}

type bind struct {
	field    string
	types    []string
	authored bool
}

type mutation struct {
	op     op.Op
	fields []string
	// opFields are input fields that also need an operation of their own.
	opFields map[string]op.Op
	// emptyFields are list fields that are no-ops when nil or empty. Only safe
	// on create mutations: on updates, an empty list clears existing values.
	emptyFields []string
	binds       []bind
	// check refuses an input, or names an operation it also needs.
	check func(input map[string]any) (op.Op, error)
}

func isEmptyList(v any) bool {
	switch s := v.(type) {
	case nil:
		return true
	case []any:
		return len(s) == 0
	case []string:
		return len(s) == 0
	default:
		return false
	}
}

var (
	pr       = []string{"PullRequest"}
	issue    = []string{"Issue"}
	issueOr  = []string{"Issue", "PullRequest"}
	repoType = []string{"Repository"}

	assignLabel = map[string]op.Op{"assigneeIds": op.Assign, "labelIds": op.Labels}
)

func reviewVerdict(input map[string]any) (op.Op, error) {
	e, ok := input["event"]
	if !ok {
		return "", nil
	}
	return verdict(e)
}

// mutations is everything agents may change through GraphQL, each under
// the operation the config must allow. Anything else, including ref writes,
// settings, and projects, is refused.
var mutations = map[string]mutation{
	"createPullRequest": {
		op:     op.PRCreate,
		fields: []string{"repositoryId", "baseRefName", "headRefName", "headRepositoryId", "title", "body", "draft", "maintainerCanModify"},
		binds:  []bind{{"repositoryId", repoType, false}},
		check: func(in map[string]any) (op.Op, error) {
			if h, ok := in["headRepositoryId"]; ok && h != in["repositoryId"] {
				return "", errorf("agents may only open PRs from a branch in the same repo")
			}
			// "owner:branch" names a branch in someone else's fork.
			if h, _ := in["headRefName"].(string); strings.Contains(h, ":") {
				return "", errorf("agents may only open PRs from a branch in the same repo")
			}
			return "", nil
		},
	},
	"updatePullRequest":             {op: op.PREdit, fields: []string{"pullRequestId", "title", "body", "state", "baseRefName", "maintainerCanModify"}, opFields: assignLabel, binds: []bind{{"pullRequestId", pr, true}}},
	"closePullRequest":              {op: op.PREdit, fields: []string{"pullRequestId"}, binds: []bind{{"pullRequestId", pr, true}}},
	"reopenPullRequest":             {op: op.PREdit, fields: []string{"pullRequestId"}, binds: []bind{{"pullRequestId", pr, true}}},
	"markPullRequestReadyForReview": {op: op.PREdit, fields: []string{"pullRequestId"}, binds: []bind{{"pullRequestId", pr, true}}},
	"convertPullRequestToDraft":     {op: op.PREdit, fields: []string{"pullRequestId"}, binds: []bind{{"pullRequestId", pr, true}}},
	"requestReviews":                {op: op.PRReviewers, fields: []string{"pullRequestId", "userIds", "union"}, binds: []bind{{"pullRequestId", pr, true}}},
	"requestReviewsByLogin":         {op: op.PRReviewers, fields: []string{"pullRequestId", "userLogins", "union"}, binds: []bind{{"pullRequestId", pr, true}}},
	"addPullRequestReview":          {op: op.ReviewComment, fields: []string{"pullRequestId", "body", "event", "commitOID", "threads"}, binds: []bind{{"pullRequestId", pr, false}}, check: reviewVerdict},
	"submitPullRequestReview":       {op: op.ReviewComment, fields: []string{"pullRequestId", "pullRequestReviewId", "body", "event"}, binds: []bind{{"pullRequestId", pr, false}, {"pullRequestReviewId", []string{"PullRequestReview"}, true}}, check: reviewVerdict},
	"addPullRequestReviewThread":    {op: op.ReviewComment, fields: []string{"pullRequestId", "pullRequestReviewId", "body", "path", "line", "side", "startLine", "startSide", "subjectType"}, binds: []bind{{"pullRequestId", pr, false}, {"pullRequestReviewId", []string{"PullRequestReview"}, true}}},
	"addComment":                    {op: op.Comment, fields: []string{"subjectId", "body"}, binds: []bind{{"subjectId", issueOr, false}}},
	"updateIssueComment":            {op: op.Comment, fields: []string{"id", "body"}, binds: []bind{{"id", []string{"IssueComment"}, true}}},
	"createIssue": {
		op:          op.IssueCreate,
		fields:      []string{"repositoryId", "title", "body"},
		opFields:    assignLabel,
		emptyFields: []string{"projectIds", "projectV2Ids", "assigneeIds", "labelIds"},
		binds:       []bind{{"repositoryId", repoType, false}},
	},
	"updateIssue":                    {op: op.IssueEdit, fields: []string{"id", "title", "body", "state"}, opFields: assignLabel, binds: []bind{{"id", issue, true}}},
	"closeIssue":                     {op: op.IssueEdit, fields: []string{"issueId", "stateReason"}, binds: []bind{{"issueId", issue, true}}},
	"reopenIssue":                    {op: op.IssueEdit, fields: []string{"issueId"}, binds: []bind{{"issueId", issue, true}}},
	"replaceActorsForAssignable":     {op: op.Assign, fields: []string{"assignableId", "actorIds", "actorLogins"}, binds: []bind{{"assignableId", issueOr, true}}},
	"addAssigneesToAssignable":       {op: op.Assign, fields: []string{"assignableId", "assigneeIds"}, binds: []bind{{"assignableId", issueOr, true}}},
	"removeAssigneesFromAssignable":  {op: op.Assign, fields: []string{"assignableId", "assigneeIds"}, binds: []bind{{"assignableId", issueOr, true}}},
	"resolveReviewThread":            {op: op.ReviewResolve, fields: []string{"threadId"}, binds: []bind{{"threadId", []string{"PullRequestReviewThread"}, false}}},
	"unresolveReviewThread":          {op: op.ReviewResolve, fields: []string{"threadId"}, binds: []bind{{"threadId", []string{"PullRequestReviewThread"}, false}}},
	"updatePullRequestReviewComment": {op: op.ReviewComment, fields: []string{"pullRequestReviewCommentId", "body"}, binds: []bind{{"pullRequestReviewCommentId", []string{"PullRequestReviewComment"}, true}}},

	"mergePullRequest":            {op: op.PRMerge, fields: []string{"pullRequestId", "commitHeadline", "commitBody", "expectedHeadOid", "mergeMethod", "authorEmail"}, binds: []bind{{"pullRequestId", pr, false}}},
	"enqueuePullRequest":          {op: op.PRMerge, fields: []string{"pullRequestId", "expectedHeadOid"}, binds: []bind{{"pullRequestId", pr, false}}},
	"dequeuePullRequest":          {op: op.PRMerge, fields: []string{"id"}, binds: []bind{{"id", pr, false}}},
	"enablePullRequestAutoMerge":  {op: op.PRMerge, fields: []string{"pullRequestId", "commitHeadline", "commitBody", "expectedHeadOid", "mergeMethod", "authorEmail"}, binds: []bind{{"pullRequestId", pr, false}}},
	"disablePullRequestAutoMerge": {op: op.PRMerge, fields: []string{"pullRequestId"}, binds: []bind{{"pullRequestId", pr, false}}},
	"addLabelsToLabelable":        {op: op.Labels, fields: []string{"labelableId", "labelIds"}, binds: []bind{{"labelableId", issueOr, false}}},
	"removeLabelsFromLabelable":   {op: op.Labels, fields: []string{"labelableId", "labelIds"}, binds: []bind{{"labelableId", issueOr, false}}},
}
