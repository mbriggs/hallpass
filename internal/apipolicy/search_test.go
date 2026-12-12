package apipolicy

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/mbriggs/hallpass/internal/gitref"
)

// An ISSUE_ADVANCED search reaches GitHub as a plain ISSUE search, which is
// the one SearchRepo confines, without gh's parentheses.
func TestAdvancedSearchIsSentAsIssue(t *testing.T) {
	t.Parallel()
	const byVar = `query($q:String!,$type:SearchType!){search(query:$q,type:$type,first:5){issueCount}}`
	vars := func(q string) map[string]any { return map[string]any{"q": q, "type": "ISSUE_ADVANCED"} }

	for q, want := range map[string]string{
		"( is:merged ) repo:acme/widgets type:pr":      "is:merged repo:acme/widgets type:pr",
		"( status is:open ) repo:acme/widgets type:pr": "status is:open repo:acme/widgets type:pr",
		"is:merged repo:acme/widgets":                  "is:merged repo:acme/widgets",
	} {
		g, err := ClassifyGraphQL(gql(byVar, vars(q)), nil)
		if err != nil {
			t.Errorf("%q: %v", q, err)
			continue
		}
		var sent struct {
			Variables struct{ Q, Type string } `json:"variables"`
		}
		if err := json.Unmarshal(g.Body, &sent); err != nil {
			t.Fatal(err)
		}
		if sent.Variables.Q != want || sent.Variables.Type != "ISSUE" {
			t.Errorf("%q: sent %q as %s, want %q as ISSUE", q, sent.Variables.Q, sent.Variables.Type, want)
		}
		if len(g.Repos) != 1 || g.Repos[0].String() != "acme/widgets" {
			t.Errorf("%q: repos %v", q, g.Repos)
		}
	}

	g, err := ClassifyGraphQL(gql(`{search(query:"( is:merged ) repo:acme/widgets",type:ISSUE_ADVANCED,first:5){issueCount}}`, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(g.Body); strings.Contains(s, "ISSUE_ADVANCED") || strings.Contains(s, "( is:merged") {
		t.Errorf("literal search sent unchanged: %s", s)
	}

	for _, q := range []string{
		"( label: ) repo:acme/widgets",
		"label: repo:acme/widgets",
		"( a ) org:acme",
		"( a )",
	} {
		if _, err := ClassifyGraphQL(gql(byVar, vars(q)), nil); err == nil {
			t.Errorf("%q passed", q)
		}
	}

	for _, typ := range []string{"ISSUE_SEMANTIC", "ISSUE_HYBRID", "REPOSITORY"} {
		if _, err := ClassifyGraphQL(gql(byVar, map[string]any{"q": "repo:acme/widgets", "type": typ}), nil); err == nil {
			t.Errorf("search of type %s passed", typ)
		}
	}

	// gh issue list --label/--search sends repository(...) before the
	// ISSUE_ADVANCED search, using separate variables for each field.
	const issueSearch = `query IssueSearch($repo:String!,$owner:String!,$type:SearchType!,$limit:Int,$query:String!){
		repository(name:$repo,owner:$owner){hasIssuesEnabled}
		search(type:$type,last:$limit,query:$query){issueCount nodes{... on Issue{number title}}}
	}`
	for _, tc := range []struct {
		query     string
		wantQuery string
		wantRepos []string
	}{
		{
			query:     "label:ci-failure repo:acme/widgets state:open type:issue",
			wantQuery: "label:ci-failure repo:acme/widgets state:open type:issue",
			wantRepos: []string{"acme/widgets", "acme/widgets"},
		},
		{
			query:     "( bug ) repo:acme/widgets state:open type:issue",
			wantQuery: "bug repo:acme/widgets state:open type:issue",
			wantRepos: []string{"acme/widgets", "acme/widgets"},
		},
		{
			query:     "label:ci-failure repo:acme/secret state:open type:issue",
			wantQuery: "label:ci-failure repo:acme/secret state:open type:issue",
			wantRepos: []string{"acme/widgets", "acme/secret"},
		},
	} {
		g, err := ClassifyGraphQL(gql(issueSearch, map[string]any{
			"owner": "acme", "repo": "widgets", "limit": 30, "type": "ISSUE_ADVANCED", "query": tc.query,
		}), nil)
		if err != nil {
			t.Errorf("IssueSearch %q: %v", tc.query, err)
			continue
		}
		var sent struct {
			Variables struct{ Query, Type string } `json:"variables"`
		}
		if err := json.Unmarshal(g.Body, &sent); err != nil {
			t.Fatal(err)
		}
		if sent.Variables.Query != tc.wantQuery || sent.Variables.Type != "ISSUE" {
			t.Errorf("IssueSearch %q: sent %q as %s, want %q as ISSUE", tc.query, sent.Variables.Query, sent.Variables.Type, tc.wantQuery)
		}
		var gotRepos []string
		for _, r := range g.Repos {
			gotRepos = append(gotRepos, r.String())
		}
		if strings.Join(gotRepos, ",") != strings.Join(tc.wantRepos, ",") {
			t.Errorf("IssueSearch %q: repos %v, want %v", tc.query, gotRepos, tc.wantRepos)
		}
		if _, err := ClassifyGraphQL(g.Body, nil); err != nil {
			t.Errorf("IssueSearch %q: reprinted body refused: %v", tc.query, err)
		}
	}

	// Rewriting a variable that is also used elsewhere would change what the
	// other field sees, so shared variables are refused wherever they appear.
	for name, q := range map[string]string{
		"earlier search": `query($q:String!,$type:SearchType!){a:search(query:$q,type:ISSUE,first:1){issueCount} b:search(query:$q,type:$type,first:1){issueCount}}`,
		"shared type":    `query($q:String!,$type:SearchType!){a:search(query:$q,type:$type,first:1){issueCount} b:search(query:"repo:acme/widgets",type:$type,first:1){issueCount}}`,
		"nested arg":     `query($q:String!,$type:SearchType!){repository(owner:"acme",name:"widgets"){issues(first:1,filterBy:{assignee:$q}){totalCount}} search(query:$q,type:$type,first:1){issueCount}}`,
		"fragment arg":   `fragment F on Repository{issues(first:1,filterBy:{assignee:$q}){totalCount}} query($q:String!,$type:SearchType!){repository(owner:"acme",name:"widgets"){...F} search(query:$q,type:$type,first:1){issueCount}}`,
		"same field":     `query($q:String!,$type:SearchType!){search(query:$q,after:$q,type:$type,first:1){issueCount}}`,
		"spread twice":   `fragment S on Query{search(query:$q,type:$type,first:1){issueCount}} query($q:String!,$type:SearchType!){...S ...S}`,
	} {
		if _, err := ClassifyGraphQL(gql(q, vars("( a ) repo:acme/widgets")), nil); err == nil {
			t.Errorf("shared variable (%s) passed", name)
		}
	}
}

func TestGroupedSearch(t *testing.T) {
	q := `( "it's down" OR label:"needs review" ) repo:acme/widgets repo:acme/tools`
	g, err := ClassifyGraphQL(gql(`query($q:String!){search(query:$q,type:ISSUE_ADVANCED,first:5){issueCount}}`, map[string]any{"q": q}), nil)
	if err != nil || len(g.Repos) != 2 || !strings.Contains(string(g.Body), "ISSUE_ADVANCED") {
		t.Fatalf("%+v %v", g, err)
	}
	for _, route := range []string{"issues", "code"} {
		d, err := ClassifyREST("GET", "/search/"+route+"?q="+url.QueryEscape(q), nil, nil)
		r, ok := d.(MultiRepoSearch)
		if err != nil || !ok || len(r.Repos) != 2 {
			t.Fatalf("%+v %v", d, err)
		}
		for _, name := range []string{"acme/widgets", "acme/tools", "acme/secret"} {
			item := map[string]any{"repository_url": "https://api.github.com/repos/" + name, "repository": map[string]any{"full_name": name}}
			if (r.Upstream.Answer(map[string]any{"items": []any{item}}) == nil) != (name != "acme/secret") {
				t.Fatal(name)
			}
		}
	}
}
func TestSearchRepo(t *testing.T) {
	t.Parallel()
	allowed := []string{
		// What gh 2.98.0 sends for gh search issues --repo.
		`( foo ) repo:acme/widgets type:issue`,
		`repo:acme/widgets`,
		`is:pr -label:x repo:acme/widgets`,
		`repo:acme/widgets superuser: café`,
	}
	for _, q := range allowed {
		repo, err := searchRepos(q, false)
		if err != nil || len(repo) != 1 || repo[0].String() != "acme/widgets" {
			t.Errorf("%q: %v, %v", q, repo, err)
		}
	}
	refused := []struct{ q, want string }{
		// GitHub reads each of these as a search of every repo the token
		// can see: repo: becomes part of the -label: term before it, or,
		// in capitals, plain text.
		{"is:issue secret -label:x\trepo:acme/widgets", "only plain spaces"},
		{"secret -label:x\nrepo:acme/widgets", "only plain spaces"},
		{"secret -label:x\vrepo:acme/widgets", "only plain spaces"},
		{"secret -label:x\u00a0repo:acme/widgets", "only plain spaces"},
		{"secret -label:x\u2028repo:acme/widgets", "only plain spaces"},
		{"secret -label:x\u3000repo:acme/widgets", "only plain spaces"},
		{"secret -label:x\u200brepo:acme/widgets", "only plain spaces"},
		{"secret -label:x(repo:acme/widgets)", "after a space"},
		{"secret (repo:acme/widgets)", "after a space"},
		{"secret REPO:acme/widgets", "in lowercase"},
		{"secret Repo:acme/widgets", "in lowercase"},
		{"secret -repo:acme/widgets", "after a space"},
		{"secret x.repo:acme/widgets", "after a space"},

		{"secret", "add repo:OWNER/NAME"},
		{"repo:acme/widgets x,repo:acme/secret", "after a space"},
		{"repo:acme/widgets org:acme", "doesn't allow org:"},
		{"repo:acme/widgets -user:acme", "doesn't allow user:"},
		{"repo:acme/widgets (OWNER:acme)", "doesn't allow owner:"},
		{"repo:acme/widgets bug OR feature", "boolean operators"},
		{`label:"x repo:acme/widgets y"`, "quotes"},
		{"repo:acme/widgets \xff", "valid UTF-8"},
		{"repo:acme", "not a GitHub repo path"},
		{"repo:acme/widgets,acme/secret", "not a GitHub repo path"},
		{"repo:acme/widgets)", "outside quotes"},
		{"repo:repo:acme/widgets", "not a GitHub repo path"},
		{"repo:/acme/widgets/", "repo:OWNER/NAME exactly"},
		{"repo:acme/widgets.git", "repo:OWNER/NAME exactly"},
	}
	for _, c := range refused {
		if repo, err := searchRepos(c.q, false); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, %v, want %q", c.q, repo, err, c.want)
		}
	}
}

// A search the broker can't confine goes without the token, over REST and
// not at all over GraphQL.
func TestSearchBypassesGetNoToken(t *testing.T) {
	t.Parallel()
	for _, q := range []string{
		"is:issue secret -label:x\trepo:acme/widgets",
		"secret -label:x(repo:acme/widgets)",
		"secret REPO:acme/widgets",
	} {
		d, err := ClassifyREST("GET", "/search/issues?"+url.Values{"q": {q}}.Encode(), nil, nil)
		a, ok := d.(AnonymousRead)
		if err != nil || !ok || a.Repo != nil {
			t.Errorf("REST %q: %+v, %v, want a read without the token", q, d, err)
		}
		body := gql(`query($q:String!){search(query:$q,type:ISSUE,first:5){nodes{... on Issue{body}}}}`, map[string]any{"q": q})
		if g, err := ClassifyGraphQL(body, nil); err == nil {
			t.Errorf("GraphQL %q: allowed for %v", q, g.Repos)
		}
	}
}

func TestIssueAnswer(t *testing.T) {
	t.Parallel()
	check := issueAnswer(gitref.Repo{Owner: "acme", Name: "widgets"})
	cases := []struct {
		answer string
		ok     bool
	}{
		{`{"total_count":0,"items":[]}`, true},
		{`{"items":[{"repository_url":"https://api.github.com/repos/acme/widgets"},{"repository_url":"https://api.github.com/repos/Acme/Widgets"}]}`, true},
		{`{"items":[{"repository_url":"https://api.github.com/repos/acme/widgets"},{"repository_url":"https://api.github.com/repos/acme/secret"}]}`, false},
		{`{"items":[{"repository_url":"https://api.github.com/repos/acme/widgets/x"}]}`, false},
		{`{"items":[{"number":1}]}`, false},
		{`{"items":[1]}`, false},
		{`{"total_count":3}`, false},
		{`[]`, false},
	}
	for _, c := range cases {
		var v any
		if err := json.Unmarshal([]byte(c.answer), &v); err != nil {
			t.Fatal(err)
		}
		if err := check(v); (err == nil) != c.ok {
			t.Errorf("%s: %v, want ok=%v", c.answer, err, c.ok)
		}
	}
}
