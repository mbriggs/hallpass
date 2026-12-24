# gh PR commands and GraphQL cases. See features/gh-graphql.md.
feature_graphql() {
  case_ gql-comment
  check 0 'https://github.com/acme/widgets/pull/1#issuecomment-1' 'gh pr comment 1 -R acme/widgets -b "looks fine"'
  fake_has addComment
  fake_has 'looks fine'
  fake_has 'followRenames: false'

  case_ gql-renames
  check fail 'hallpass only allows repository(followRenames: false)' "gh api graphql -f query='{repository(owner:\"acme\",name:\"widgets\",followRenames:true){name}}'"
  fake_lacks 'followRenames: true'

  case_ gql-merge
  check fail 'GraphQL: hallpass: agents may not merge PRs' 'gh pr merge 1 -R acme/widgets --squash'
  fake_lacks mergePullRequest

  case_ gql-approve
  check fail 'agents may not approve PRs or request changes in acme/widgets' 'gh pr review 1 -R acme/widgets --approve'
  fake_lacks APPROVE

  case_ gql-allowlist
  check fail "acme/secret isn't in hallpass's allowlist" 'gh pr comment 1 -R acme/secret -b hi'
  fake_lacks acme/secret

  # gh pr can't reach PR 2, because the fake answers every
  # PullRequestByNumber with PR 1, so name the node directly.
  case_ gql-author
  check fail 'agents may only change PRs, issues, and comments you wrote' "gh api graphql -f query='mutation{closePullRequest(input:{pullRequestId:\"PR_2\"}){clientMutationId}}'"
  fake_has 'nodes(ids'
  fake_lacks closePullRequest

  case_ gql-chatops
  check fail "hallpass doesn't post text with the line \"/merge\"" 'gh pr comment 1 -R acme/widgets -b "/merge"'
  fake_lacks '/merge'

  case_ gql-chatops-path
  check 0 'https://github.com/acme/widgets/pull/1#issuecomment-1' 'gh pr comment 1 -R acme/widgets -b "/tmp/out is where the run left it"'
  fake_has '/tmp/out is where the run left it'

  case_ gql-pr-search
  check 0 'fake search pr' 'gh pr list -R acme/widgets --state all --search is:merged'
  fake_has 'is:merged repo:acme/widgets type:pr'
  fake_lacks '( is:merged'
  fake_lacks 'ISSUE_ADVANCED'

  case_ gql-pr-search-other-repo-answer
  check fail 'with a result from another repo, so hallpass refused the whole answer' 'gh pr list -R acme/widgets --state all --search leak'
  fake_has PullRequestSearch

  case_ gql-pr-search-allowlist
  check fail "acme/secret isn't in hallpass's allowlist" 'gh pr list -R acme/secret --state all --search is:merged'
  fake_lacks PullRequestSearch

  case_ gql-pr-search-colon
  check fail "doesn't allow a search term ending in a colon" "gh pr list -R acme/widgets --state all --search 'label:'"
  fake_lacks PullRequestSearch

  case_ gql-issue-label
  check 0 'fake ci failure' 'gh issue list -R acme/widgets --label ci-failure'
  fake_has 'label:ci-failure repo:acme/widgets state:open type:issue'
  fake_lacks 'ISSUE_ADVANCED'

  case_ gql-issue-label-allowlist
  check fail "acme/secret isn't in hallpass's allowlist" 'gh issue list -R acme/secret --label ci-failure'
  fake_lacks IssueSearch
}
