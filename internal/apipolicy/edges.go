package apipolicy

import (
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
)

// edgeView decides the view below an object-typed field of owner. An edge no
// table lists is refused, so one GitHub adds stays closed until someone
// decides where it leads.
func (w *walker) edgeView(v view, ownerDef *ast.Definition, def *ast.FieldDefinition, child *ast.Definition) (view, error) {
	owner, field := ownerDef.Name, def.Name
	if v == identity {
		// Identity reads may only hop to an owner's or repo's name, or list the
		// members of a connection they were already given, like a PR's
		// assignees. They can't enter a new connection. The repo an object
		// belongs to, like a sub-issue's parent's, is an identity read too,
		// but not a repo looked up by name.
		if (field == "owner" || field == "organization" || field == "repository") && !isConnection(child) && len(def.Arguments) == 0 {
			return identity, nil
		}
		// The default branch's name, for gh pr create on a fork. Its
		// target and history are a further hop, which this refuses.
		if owner == "Repository" && field == "defaultBranchRef" {
			return identity, nil
		}
		if isWrapper(owner) && (field == "nodes" || field == "edges" || field == "node" || field == "pageInfo") {
			return identity, nil
		}
		return identity, errorf("hallpass doesn't allow reading %s.%s here, because it may be outside the repo you named", owner, field)
	}
	// Connections and edges carry the view of the field that led to them.
	if isWrapper(owner) && (field == "nodes" || field == "edges" || field == "node" || field == "pageInfo") {
		return v, nil
	}
	key := owner + "." + field
	switch target := unwrap(w.schema, child); {
	case sameRepo[key]:
		return full, nil
	case strings.HasSuffix(owner, "Payload") && !w.isPivot(target) && w.isRepoContent(target):
		// A mutation's payload is what it changed, in the repo it was bound
		// to.
		return full, nil
	case strings.HasSuffix(owner, "Payload") && w.isPivot(target):
		return identity, nil
	case linked[key], linked["*."+field] && !looksUp(def):
		return identity, nil
	}
	return identity, errorf("hallpass doesn't allow reading %s, because it isn't on the list of fields known to stay in the repo you named", key)
}

// looksUp reports whether a field takes an argument beyond paging and order.
// One like User.repository(name:) or IssueType.issues(repositoryId:) finds
// an object by the caller's choice, rather than following a link.
func looksUp(def *ast.FieldDefinition) bool {
	return slices.ContainsFunc(def.Arguments, func(a *ast.ArgumentDefinition) bool {
		return !slices.Contains([]string{"first", "last", "after", "before", "orderBy"}, a.Name)
	})
}

func isWrapper(name string) bool {
	return strings.HasSuffix(name, "Connection") || strings.HasSuffix(name, "Edge")
}

func isConnection(d *ast.Definition) bool { return isWrapper(d.Name) }

// unwrap finds the node type behind a connection or edge type.
func unwrap(s *ast.Schema, d *ast.Definition) *ast.Definition {
	for range 3 {
		if !isWrapper(d.Name) {
			return d
		}
		f := d.Fields.ForName("nodes")
		if f == nil {
			f = d.Fields.ForName("node")
		}
		if f == nil {
			return d
		}
		d = s.Types[f.Type.Name()]
	}
	return d
}

// pivotTypes are objects that live outside any one repo: accounts, repos
// themselves, and projects. Reads reaching them get names and IDs only.
var pivotTypes = map[string]bool{
	"Repository": true, "User": true, "Organization": true, "Bot": true, "Mannequin": true,
	"Team": true, "Enterprise": true, "EnterpriseUserAccount": true, "App": true,
	"ProjectV2": true, "Project": true,
}

func (w *walker) isPivot(d *ast.Definition) bool {
	for _, p := range w.possible(d) {
		if pivotTypes[p] {
			return true
		}
	}
	return false
}

// isRepoContent reports whether d, and every type it may be, belongs to a
// repo.
func (w *walker) isRepoContent(d *ast.Definition) bool {
	types := w.possible(d)
	for _, p := range types {
		f := w.schema.Types[p].Fields.ForName("repository")
		if f == nil || len(f.Arguments) > 0 {
			return false
		}
	}
	return len(types) > 0
}

func (w *walker) possible(d *ast.Definition) []string {
	if d.Kind == ast.Object {
		return []string{d.Name}
	}
	var out []string
	for _, p := range w.schema.GetPossibleTypes(d) {
		out = append(out, p.Name)
	}
	return out
}

// sameRepo lists edges read in full: they stay inside the parent's repo, or
// lead to a detail of the parent itself, like a check run's steps.
var sameRepo = edgeSet(`
	Repository.pullRequest Repository.pullRequests Repository.issue Repository.issues
	Repository.issueOrPullRequest Repository.object Repository.ref Repository.refs
	Repository.defaultBranchRef Repository.labels Repository.label Repository.milestones
	Repository.milestone Repository.releases Repository.release Repository.latestRelease
	Repository.codeOfConduct Repository.contactLinks Repository.contributingGuidelines
	Repository.environment Repository.environments Repository.fundingLinks
	Repository.issueTemplates Repository.pullRequestTemplates Repository.languages Repository.licenseInfo
	Repository.primaryLanguage Repository.repositoryTopics Repository.submodules
	EnqueuePullRequestPayload.mergeQueueEntry DequeuePullRequestPayload.mergeQueueEntry
	License.conditions License.limitations License.permissions

	PullRequest.commits PullRequest.comments PullRequest.reviews PullRequest.latestReviews
	PullRequest.latestOpinionatedReviews PullRequest.reviewThreads PullRequest.reviewRequests
	PullRequest.baseRef PullRequest.mergeCommit PullRequest.potentialMergeCommit
	PullRequest.labels PullRequest.milestone PullRequest.timelineItems PullRequest.projectItems
	PullRequest.projectCards PullRequest.files PullRequest.autoMergeRequest
	PullRequest.mergeQueueEntry PullRequest.reactionGroups PullRequest.reactions
	PullRequest.stack PullRequest.stackEntry PullRequest.statusCheckRollup
	PullRequest.suggestedReviewerActors PullRequest.suggestedReviewers
	PullRequest.userContentEdits PullRequest.viewerLatestReviewRequest
	PullRequestStack.entries PullRequestStackEntry.stack
	PullRequestCommit.commit PullRequestCommit.pullRequest
	PullRequestReview.comments PullRequestReview.commit PullRequestReview.pullRequest
	PullRequestReview.reactionGroups PullRequestReview.reactions PullRequestReview.userContentEdits
	PullRequestReviewThread.comments PullRequestReviewThread.pullRequest
	PullRequestReviewComment.pullRequest PullRequestReviewComment.pullRequestReview
	PullRequestReviewComment.commit PullRequestReviewComment.originalCommit
	PullRequestReviewComment.reactionGroups PullRequestReviewComment.reactions
	PullRequestReviewComment.userContentEdits

	Issue.comments Issue.labels Issue.milestone Issue.timelineItems Issue.projectItems
	Issue.projectCards Issue.issueDependenciesSummary Issue.issueFieldValues
	Issue.linkedBranches Issue.pinnedIssueComment Issue.reactionGroups Issue.reactions
	Issue.subIssuesSummary Issue.userContentEdits
	IssueComment.issue IssueComment.pullRequest IssueComment.reactionGroups
	IssueComment.reactions IssueComment.userContentEdits
	LabeledEvent.label UnlabeledEvent.label ReviewDismissedEvent.pullRequestCommit
	DeploymentEnvironmentChangedEvent.deploymentStatus
	Label.issues Label.pullRequests Milestone.issues Milestone.pullRequests

	Commit.statusCheckRollup Commit.status Commit.checkSuites Commit.parents Commit.history
	Commit.tree Commit.file Commit.author Commit.authors Commit.committer Commit.signature
	Commit.blame Commit.submodules
	Blame.ranges BlameRange.commit Tag.tagger Tag.target
	Ref.target Ref.compare Tree.entries TreeEntry.object TreeEntry.language TreeEntry.submodule

	StatusCheckRollup.contexts StatusCheckRollup.commit Status.context Status.contexts
	Status.commit StatusContext.commit
	StatusCheckRollupContextConnection.checkRunCountsByState
	StatusCheckRollupContextConnection.statusContextCountsByState
	CheckSuite.checkRuns CheckSuite.commit CheckSuite.workflowRun
	CheckRun.checkSuite CheckRun.annotations CheckRun.steps CheckRun.pendingDeploymentRequest
	CheckAnnotation.location CheckAnnotationSpan.start CheckAnnotationSpan.end
	WorkflowRun.checkSuite WorkflowRun.workflow WorkflowRun.file
	WorkflowRun.deploymentReviews WorkflowRun.pendingDeploymentRequests
	WorkflowRunFile.run Workflow.runs
	DeploymentRequest.environment DeploymentReview.environments

	Release.reactionGroups Release.reactions Release.releaseAssets
`)

// linked lists edges that may lead outside the parent's repo: to an account,
// a project, or an issue or PR in another repo. What they lead to is read
// with the identity view. *.field covers that field on every type, unless it
// takes an argument that looks something up.
var linked = edgeSet(`
	*.actor *.app *.assignedActors *.assignee *.assignees *.author *.closer *.creator
	*.deletedBy *.deletedCommentAuthor *.disabler *.editor *.enabledBy *.enabler *.enqueuer
	*.mentions *.mergedBy *.onBehalfOf *.participants *.pinnedBy *.reactors
	*.requestedReviewer *.resolvedBy *.reviewer *.reviewers *.signer *.uploadedBy *.user
	*.users *.owner *.headRepositoryOwner

	*.repository *.baseRepository *.commitRepository *.fromRepository *.headRepository
	Repository.parent Repository.templateRepository Repository.forks
	Repository.assignableUsers Repository.collaborators Repository.mentionableUsers
	Repository.stargazers Repository.suggestedActors Repository.watchers
	Issue.suggestedActors PullRequest.suggestedActors

	*.project Repository.projectV2 Repository.projectsV2 Repository.projects
	Repository.recentProjects Issue.projectV2 Issue.projectsV2 PullRequest.projectV2
	PullRequest.projectsV2 ProjectCard.column
	ProjectV2Item.fieldValueByName ProjectV2Item.fieldValues

	*.assignable *.canonical *.closable *.duplicate *.issue *.labelable
	*.lockable *.pullRequest *.reactable *.subject *.subscribable
	*.blockedIssue *.blockingIssue *.subIssue *.duplicateOf
	Issue.blockedBy Issue.blocking Issue.parent Issue.relatesTo Issue.subIssues
	Issue.trackedInIssues Issue.trackedIssues Issue.closedByPullRequestsReferences
	PullRequest.closingIssuesReferences ParentIssueAddedEvent.parent
	ParentIssueRemovedEvent.parent CrossReferencedEvent.source CrossReferencedEvent.target
	ConnectedEvent.source DisconnectedEvent.source
	Commit.associatedPullRequests Ref.associatedPullRequests CheckSuite.matchingPullRequests

	*.headRef *.ref *.mergeRef CheckSuite.branch Release.tag Ref.branchProtectionRule
	*.mergeQueue Repository.mergeQueue PullRequest.viewerLatestReview
	PullRequestReviewComment.replyTo ReviewDismissedEvent.review *.issueComment
	*.deployment Repository.deployments Commit.deployments
	Repository.discussion Repository.discussions Repository.discussionCategories
	Repository.discussionCategory Repository.pinnedDiscussions Repository.pinnedIssues

	Issue.issueType Repository.issueType Repository.issueTypes IssueTypeAddedEvent.issueType
	IssueTypeChangedEvent.issueType IssueTypeChangedEvent.prevIssueType
	IssueTypeRemovedEvent.issueType *.field RepositoryTopic.topic
`)

func edgeSet(list string) map[string]bool {
	set := map[string]bool{}
	for e := range strings.FieldsSeq(list) {
		set[e] = true
	}
	return set
}

// filesTypes hold what a repo's files say, or lead to it. A review comment's
// diffHunk does too, but the rest of the comment doesn't.
var filesTypes = map[string]bool{
	"Blob": true, "Tree": true, "TreeEntry": true, "Blame": true, "Submodule": true,
	"ContributingGuidelines": true, "IssueTemplate": true, "PullRequestTemplate": true,
	"CodeOfConduct": true,
}

// identityScalars are what a read may see of an object that may be outside
// the named repo.
var identityScalars = map[string]bool{
	"id": true, "databaseId": true, "login": true, "name": true, "nameWithOwner": true,
	"url": true, "resourcePath": true, "avatarUrl": true, "slug": true, "isPrivate": true,
	"isFork": true, "isArchived": true, "number": true, "state": true, "title": true,
	"totalCount": true, "hasNextPage": true, "hasPreviousPage": true, "endCursor": true, "startCursor": true,
}

// identityField reports whether an identity read may see owner.name: the
// config's setting if it has one, else the built-in tables.
func (w *walker) identityField(owner, name string) bool {
	if on, set := w.grants.fieldOn(owner + "." + name); set {
		return on
	}
	if commitNames[name] && slices.Contains(w.possible(w.schema.Types[owner]), "Commit") {
		return false
	}
	return identityScalars[name] || identityFields[owner+"."+name]
}

// commitNames are the identity fields that give away a commit's full SHA.
// Forks share one object store, so the SHA of a commit in a private fork
// would let the agent read it through an allowed repo in the same network.
var commitNames = map[string]bool{"id": true, "url": true, "resourcePath": true}

// identityFields are further fields of one type that a read may see of an
// object that may be outside the named repo, each because gh needs it and
// it says nothing about a repo's code, issues, or PRs. Keep this to what gh
// asks for.
var identityFields = map[string]bool{
	// gh pr create reads these of the repo's parent, which for a fork can
	// be a repo the allowlist doesn't cover. They're settings and a
	// one-line description.
	"Repository.hasIssuesEnabled": true,
	"Repository.hasWikiEnabled":   true,
	"Repository.viewerPermission": true,
	"Repository.description":      true,
	// gh pr status reads it through PullRequest.baseRef.
	"BranchProtectionRule.requiresStrictStatusChecks":   true,
	"BranchProtectionRule.requiresStatusChecks":         true,
	"BranchProtectionRule.requiredStatusCheckContexts":  true,
	"BranchProtectionRule.requiresApprovingReviews":     true,
	"BranchProtectionRule.requiredApprovingReviewCount": true,
	// gh issue view and gh issue create show an issue's type, which its
	// organization defines.
	"IssueType.color":       true,
	"IssueType.description": true,
	// gh issue view and gh pr view show an item's Status in a project.
	"ProjectV2ItemFieldSingleSelectValue.optionId": true,
}

// settingsTypes are objects that hold a repo's settings or its security
// findings: rulesets and the rules they apply to a ref, branch protection's
// allowances, deploy keys, and Dependabot alerts. No read may reach one,
// by any field that leads to it or by a fragment that names it, and no
// field: grant opens one. deniedFields closes the fields of Repository
// that lead here, but other objects do too, like Ref.rules and
// Ref.refUpdateRule, and a type with no repository field would otherwise
// get the full view.
//
// BranchProtectionRule exposes only the check and review requirements
// in identityFields. CheckField keeps grants from opening the rest.
var settingsTypes = map[string]bool{
	"RepositoryRule": true, "RepositoryRuleset": true, "RepositoryRulesetBypassActor": true,
	"RepositoryRuleConditions": true, "RefUpdateRule": true,
	"BranchProtectionRuleConflict": true, "PushAllowance": true, "ReviewDismissalAllowance": true,
	"BypassPullRequestAllowance": true, "BypassForcePushAllowance": true,
	"DeploymentProtectionRule": true, "DeployKey": true,
	"RepositoryVulnerabilityAlert": true,
}

// deniedFields are fields agents can't read even in an allowed repo.
var deniedFields = map[string]bool{
	// A temporary credential for cloning the private repo.
	"Repository.tempCloneToken": true,
	// Whatever a deploy tool put there. REST answers have it removed.
	"Deployment.payload": true,
	// Settings, which the README says agents can't read.
	"Repository.deployKeys":            true,
	"Repository.rulesets":              true,
	"Repository.ruleset":               true,
	"Repository.codeowners":            true,
	"Repository.interactionAbility":    true,
	"Repository.branchProtectionRules": true,
	// REST's read floor has properties, and environments' protection
	// rules are settings. Many types lead to an environment, so the rules
	// are denied on Environment itself.
	"Repository.repositoryCustomPropertyValue":  true,
	"Repository.repositoryCustomPropertyValues": true,
	"Environment.protectionRules":               true,
}
