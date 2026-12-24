package apipolicy

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/mbriggs/hallpass/internal/gitref"
)

func TestCodeSearchRepo(t *testing.T) {
	t.Parallel()
	// The first four are what gh 2.98.0 sent for gh search code --repo.
	allowed := []string{
		`widget repo:acme/widgets`,
		`"\"exact phrase\" widget" extension:go filename:main.go in:file language:go repo:acme/widgets`,
		`widget in:path repo:acme/widgets`,
		`"exact phrase" repo:acme/widgets`,
		`REPO:Acme/Widgets size:>100 path:src fork:true`,
		`"a or b" "not this" repo:acme/widgets`,
		`(widget) repo:acme/widgets`,
		`repo:acme/widgets (widget)`,
		`superuser: repo:acme/widgets`,
		`'single' repo:acme/widgets`,
	}
	for _, q := range allowed {
		repo, err := searchRepos(q, true)
		if err != nil || len(repo) != 1 || repo[0].Key() != "acme/widgets" {
			t.Errorf("%s: %v, %v", q, repo, err)
		}
	}
	refused := []struct{ q, want string }{
		{`widget`, "add repo:OWNER/NAME (gh search code --repo OWNER/NAME)"},
		{`widget user:acme`, "doesn't allow user:"},
		{`widget org:acme repo:acme/widgets`, "doesn't allow org:"},
		{`widget owner:acme repo:acme/widgets`, "doesn't allow owner:"},
		{`widget -user:acme repo:acme/widgets`, "doesn't allow user:"},
		{`"user:acme" repo:acme/widgets`, "doesn't allow user:"},
		{`"repo:acme/secret" repo:acme/widgets`, "after a space"},
		{`x.repo:acme/secret repo:acme/widgets`, "after a space"},
		{"x repo:acme/secret repo:acme/widgets", "only plain spaces"},
		{`"repo:acme/widgets"`, "outside quotes"},
		{`-repo:acme/widgets`, "outside quotes"},
		{`repo:acme/widgets"x"`, "outside quotes"},
		{`foo OR bar repo:acme/widgets`, "boolean operators"},
		{`NOT bar repo:acme/widgets`, "boolean operators"},
		{`"unclosed repo:acme/widgets`, "unclosed quote"},
		{`"\" repo:acme/widgets`, "unclosed quote"},
		{`widget repo:acme`, "not a GitHub repo path"},
		{`x(repo:acme/widgets`, "after a space"},
		{"x\trepo:acme/widgets", "only plain spaces"},
		{`repo:/acme/widgets/`, "repo:OWNER/NAME exactly"},
		{`repo:acme/widgets.git`, "repo:OWNER/NAME exactly"},
	}
	for _, c := range refused {
		if repo, err := searchRepos(c.q, true); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, %v, want %q", c.q, repo, err, c.want)
		}
	}
}

func TestClassifyCodeSearch(t *testing.T) {
	t.Parallel()
	target := "/search/code?page=1&per_page=30&q=widget+repo%3Aacme%2Fwidgets"
	d, err := ClassifyREST("GET", target, nil, nil)
	r, ok := d.(RepoRead)
	if err != nil || !ok || r.Route() != "GET /search/code" || r.Repo.String() != "acme/widgets" || !r.NeedsToken || r.Upstream.Answer == nil || r.Upstream.Path != target {
		t.Fatalf("%+v, %v", d, err)
	}
	// Unlike other GETs nothing covers, a code search the broker can't
	// confine isn't sent without the token: GitHub would only answer 401.
	for _, q := range []string{"widget", "widget user:acme"} {
		r, err := ClassifyREST("GET", "/search/code?q="+url.QueryEscape(q), nil, nil)
		if err == nil || !strings.Contains(err.Error(), "--repo OWNER/NAME") {
			t.Errorf("%s: %+v, %v", q, r, err)
		}
	}
}

func TestCodeAnswer(t *testing.T) {
	t.Parallel()
	repo := gitref.Repo{Owner: "acme", Name: "widgets"}
	item := func(full string) string {
		return `{"name":"x","path":"a.go","repository":{"full_name":"` + full + `"},"text_matches":[{"fragment":"code"}]}`
	}
	const other = "with a result from another repo"
	cases := []struct {
		body, want string
	}{
		{`{"total_count":2,"items":[` + item("acme/widgets") + `,` + item("ACME/Widgets") + `]}`, ""},
		{`{"total_count":0,"items":[]}`, ""},
		{`{"total_count":2,"items":[` + item("acme/widgets") + `,` + item("acme/secret") + `]}`, other},
		{`{"items":[` + item("acme/widgets-old") + `]}`, "Check for renamed repositories"},
		{`{"items":[{"path":"a.go"}]}`, other},
		{`{"items":[{"path":"a.go","repository":{"full_name":7}}]}`, other},
		{`{"items":{}}`, "no list of results"},
		{`{"items":null}`, "no list of results"},
		{`[]`, "no list of results"},
		{`{"items":["acme/widgets"]}`, other},
	}
	for _, c := range cases {
		var v any
		if err := json.Unmarshal([]byte(c.body), &v); err != nil {
			t.Fatal(err)
		}
		err := codeAnswer(repo)(v)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.body, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", c.body, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "acme/secret") {
			t.Errorf("%s: the refusal names the other repo: %v", c.body, err)
		}
	}
}

// A contents deny would turn code search into a test of what the denied
// files hold, so it closes code search in that repo entirely.
func TestCodeSearchContentsDeny(t *testing.T) {
	t.Parallel()
	target := "/search/code?q=" + url.QueryEscape("AKIA repo:acme/widgets")
	for _, c := range []struct {
		deny []string
		want string
	}{
		{nil, ""},
		{[]string{"deployments", "actions/runs/#/logs"}, ""},
		{[]string{"contents/secret/**"}, "the policy for acme/widgets denies reading some of its files"},
		{[]string{"contents"}, "the policy for acme/widgets denies reading some of its files"},
	} {
		g := &Grants{Reads: func(gitref.Repo) []ReadLayer {
			return []ReadLayer{{From: "global"}, {From: "acme/widgets", Deny: c.deny}}
		}}
		r, err := ClassifyREST("GET", target, nil, g)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("deny %v: %v", c.deny, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("deny %v: %+v, %v", c.deny, r, err)
		}
	}
}

// A code search the broker allows names only scopes for the
// repos it returns, however GitHub splits the query into terms. This checks
// that against the raw text, with no tokenizing at all.
func FuzzCodeSearchRepo(f *testing.F) {
	for _, q := range []string{
		`widget repo:acme/widgets`,
		`"\"exact phrase\" widget" extension:go filename:main.go in:file language:go repo:acme/widgets`,
		`widget in:path repo:acme/widgets`,
		`"repo:acme/secret" repo:acme/widgets`,
		`foo "bar \\" repo:acme/x" repo:acme/widgets`,
		`(a) -org:acme repo:acme/widgets`,
		"x\trepo:acme/widgets\n",
	} {
		f.Add(q)
	}
	scope := regexp.MustCompile(`(?:^|[^a-z0-9])(repo|org|user|owner):([^\s()"]*)`)
	f.Fuzz(func(t *testing.T, q string) {
		repo, err := searchRepos(q, true)
		if err != nil {
			return
		}
		ms := scope.FindAllStringSubmatch(strings.ToLower(q), -1)
		if len(ms) != len(repo) {
			t.Fatal(q)
		}
		for i, m := range ms {
			if m[1] != "repo" {
				t.Fatalf("%q allowed for %s, but holds scopes %q", q, repo, ms)
			}
			if got, err := gitref.ParseRepo(m[2]); err != nil || got.Key() != repo[i].Key() {
				t.Fatalf("%q allowed for %s, but its repo: names %q", q, repo, m[2])
			}
		}
	})
}

// A regex must not hide a top-level OR, or the search covers every repo.
func TestRegexHidesNothing(t *testing.T) {
	t.Parallel()
	for q, ok := range map[string]bool{
		`repo:acme/widgets /a(b/ OR secret /)/`:       false,
		`repo:acme/widgets /a"/ OR secret /"b/`:       false,
		`repo:acme/widgets /a b(c/ OR secret /)/`:     false,
		`repo:acme/widgets /[/](/ OR secret /)/`:      false,
		`repo:acme/widgets path:/a(b/ OR secret /)/`:  false,
		`repo:acme/widgets -/a(b/ OR secret /)/`:      false,
		`repo:acme/widgets "x"/a(b/ OR secret /)/`:    false,
		`repo:acme/widgets /ab/ OR secret`:            false,
		`repo:acme/widgets /ab+c/`:                    true,
		`repo:acme/widgets "a phrase" /ab+c/`:         true,
		`repo:acme/widgets path:cmd/main.go (a OR b)`: true,
		`repo:acme/widgets path:**/x.go (a OR b)`:     true,
	} {
		if _, err := searchRepos(q, true); (err == nil) != ok {
			t.Errorf("%s: %v, want allowed %v", q, err, ok)
		}
	}
}
