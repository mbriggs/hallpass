package apipolicy

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The broker checks its own parse of a GraphQL request and sends GitHub
// that parse printed back out. The printed request must classify exactly as
// the checked one did, or the check and what GitHub runs disagree.
func FuzzGraphQLReprint(f *testing.F) {
	for _, body := range captureGraphQL(f) {
		var req struct {
			Query     string          `json:"query"`
			Variables json.RawMessage `json:"variables"`
		}
		if err := json.Unmarshal([]byte(body), &req); err != nil {
			f.Fatal(err)
		}
		f.Add(req.Query, string(req.Variables))
	}
	for _, q := range []string{
		`{repository(owner:"acme",name:"widgets"){issue(number:1){title body}}}`,
		`query($o:String!,$n:String!){r:repository(owner:$o,name:$n){...F}} fragment F on Repository{name}`,
		`{nodes(ids:["PR_a","I_b"]){id ... on PullRequest{title}}}`,
		`{search(query:"repo:acme/widgets is:open label:bug",type:ISSUE,first:5){issueCount}}`,
		`query($o:String!,$n:String!,$q:String!,$t:SearchType!){repository(owner:$o,name:$n){hasIssuesEnabled} search(query:$q,type:$t,first:5){issueCount}}`,
		`mutation{addComment(input:{subjectId:"X",body:"say \"hi\"\\n\u00e9"}){clientMutationId}}`,
		`{viewer{login}}`,
		`mutation{addComment(input:{subjectId:"X",body:"""block\nstring"""}){clientMutationId}}`,
		`mutation($i:AddLabelsToLabelableInput!){addLabelsToLabelable(input:$i){clientMutationId}}`,
	} {
		vars := `{"o":"acme","n":"widgets","q":"label:ci-failure repo:acme/widgets state:open type:issue","t":"ISSUE_ADVANCED","i":{"labelableId":"X","labelIds":["L"]}}`
		// Each seed is allowed, so the fuzzer starts past the checks.
		if _, err := ClassifyGraphQL(fuzzGQL(q, vars), nil); err != nil {
			f.Fatalf("seed %s is refused: %v", q, err)
		}
		f.Add(q, vars)
	}
	f.Fuzz(func(t *testing.T, query, vars string) {
		body := fuzzGQL(query, vars)
		g, err := ClassifyGraphQL(body, nil)
		if err != nil {
			return
		}
		again, err := ClassifyGraphQL(g.Body, nil)
		if err != nil {
			t.Fatalf("checked %s\nbut sent %s\nwhich is refused: %v", body, g.Body, err)
		}
		if again.Mutation != g.Mutation || !slices.Equal(again.Fields, g.Fields) ||
			!reflect.DeepEqual(again.Repos, g.Repos) || !reflect.DeepEqual(again.Nodes, g.Nodes) {
			t.Fatalf("checked %s as %+v\nbut sent %s, which is %+v", body, g, g.Body, again)
		}
		if !bytes.Equal(again.Body, g.Body) {
			t.Fatalf("printing isn't stable:\n%s\n%s", g.Body, again.Body)
		}
	})
}

// fuzzGQL builds a request body, leaving out vars unless it's valid JSON.
func fuzzGQL(query, vars string) []byte {
	req := map[string]any{"query": query}
	if json.Valid([]byte(vars)) {
		req["variables"] = json.RawMessage(vars)
	}
	body, _ := json.Marshal(req)
	return body
}

// captureGraphQL returns the GraphQL bodies gh sent in the recorded captures.
func captureGraphQL(tb testing.TB) []string {
	tb.Helper()
	files, _ := filepath.Glob("testdata/gh-*-capture.jsonl")
	var out []string
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			tb.Fatal(err)
		}
		for line := range bytes.Lines(data) {
			var rec struct{ Head, Body string }
			if err := json.Unmarshal(line, &rec); err != nil {
				tb.Fatal(err)
			}
			if strings.HasPrefix(rec.Head, "POST /graphql ") {
				out = append(out, strings.ReplaceAll(rec.Body, `"id":""`, `"id":"PR_x"`))
			}
		}
	}
	if len(out) == 0 {
		tb.Fatal("no GraphQL requests in testdata")
	}
	return out
}
