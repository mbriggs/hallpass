package apipolicy

import (
	"net/http"
	"slices"
	"testing"
)

// A deny of contents/... holds on every other route to a file.
func TestContentsDenyCoversREST(t *testing.T) {
	t.Parallel()
	deny := grants(nil, ReadLayer{From: "acme/widgets", Deny: []string{"contents/secrets/**"}})
	get := func(path string, g *Grants) (Upstream, error) {
		d, err := ClassifyREST(http.MethodGet, "/repos/acme/widgets/"+path, nil, g)
		r, _ := d.(RepoRead)
		return r.Upstream, err
	}
	for _, path := range []string{
		"git/blobs/" + sha, "readme", "readme/secrets", "compare/main...x", "pulls/1/files",
		"commits/main", "commits/feature/x", "commits/status",
	} {
		if _, err := get(path, nil); err != nil {
			t.Errorf("%s with no deny: %v", path, err)
		}
		if _, err := get(path, deny); err == nil {
			t.Errorf("%s passes a contents deny", path)
		}
	}
	for _, path := range []string{"contents/README.md", "commits", "commits/main/status", "commits/feature/x/check-runs", "issues/1", "git/trees/main"} {
		if up, err := get(path, deny); err != nil || up.JSON {
			t.Errorf("%s: %+v, %v", path, up, err)
		}
	}
	for _, path := range []string{"pulls/1", "pulls/1/comments", "pulls/comments/1", "pulls/1/reviews/2/comments"} {
		up, err := get(path, deny)
		if err != nil || !up.JSON || !slices.Contains(up.Strip, "diff_hunk") {
			t.Errorf("%s: %+v, %v", path, up, err)
		}
	}
	// A policy that opens one of them on purpose has the last word.
	open := grants(nil, ReadLayer{From: "global", Deny: []string{"contents/x"}}, ReadLayer{From: "acme/widgets", Allow: []string{"pulls/#/files"}})
	if _, err := get("pulls/1/files", open); err != nil {
		t.Error(err)
	}
}

// GitHub answers a review comment with the diff it's on.
func TestContentsDenyHidesDiffsInWrites(t *testing.T) {
	t.Parallel()
	deny := grants(nil, ReadLayer{From: "acme/widgets", Deny: []string{"contents/secrets/**"}})
	for path, method := range map[string]string{
		"pulls/1/comments/9/replies": http.MethodPost, "pulls/comments/9": http.MethodPatch,
	} {
		for _, g := range []*Grants{nil, deny} {
			d, err := ClassifyREST(method, "/repos/acme/widgets/"+path, []byte(`{"body":"x"}`), g)
			w, ok := d.(RepoWrite)
			if err != nil || !ok {
				t.Fatalf("%s: %T, %v", path, d, err)
			}
			if hidden := w.Upstream.JSON && slices.Contains(w.Upstream.Strip, "diff_hunk"); hidden != (g == deny) {
				t.Errorf("%s: hidden %v with grants %v", path, hidden, g)
			}
		}
	}
}

func TestMutationPayloadsReadInFull(t *testing.T) {
	t.Parallel()
	for _, q := range []string{
		`mutation{updateIssueComment(input:{id:"IC_1",body:"x"}){issueComment{id body updatedAt}}}`,
		`mutation{convertPullRequestToDraft(input:{pullRequestId:"PR_1"}){pullRequest{number isDraft}}}`,
		`mutation{enqueuePullRequest(input:{pullRequestId:"PR_1"}){mergeQueueEntry{id position state}}}`,
	} {
		if _, err := ClassifyGraphQL(gql(q, nil), nil); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
}

func TestCheckFieldKeepsCommitNames(t *testing.T) {
	t.Parallel()
	for _, f := range []string{"Commit.url", "Commit.oid", "GitObject.oid", "Node.id", "UniformResourceLocatable.url"} {
		if CheckField(f) == nil {
			t.Errorf("CheckField(%q) passed", f)
		}
	}
}
