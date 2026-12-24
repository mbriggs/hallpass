package apipolicy

import (
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mbriggs/hallpass/internal/gitref"
)

func inRepo(sel string) []byte {
	return gql(`{repository(owner:"acme",name:"widgets"){`+sel+`}}`, nil)
}

// Each of these once read something outside the named repo, or could have.
func TestEdgesOutOfTheRepoAreRefused(t *testing.T) {
	t.Parallel()
	for name, sel := range map[string]string{
		"every repo with a topic":     `repositoryTopics(first:1){nodes{topic{repositories(first:5){nodes{nameWithOwner}}}}}`,
		"issue type's issues by repo": `issueTypes(first:1){nodes{issues(first:5,repositoryId:"R_x"){nodes{title}}}}`,
		"project field text":          `issue(number:1){projectItems(first:1){nodes{fieldValueByName(name:"Notes"){... on ProjectV2ItemFieldTextValue{text}}}}}`,
		"compare with a fork":         `ref(qualifiedName:"main"){compare(headRef:"someone:main"){aheadBy}}`,
		"compare with a short SHA":    `ref(qualifiedName:"main"){compare(headRef:"c77a5f1"){aheadBy}}`,
		"compare with an expression":  `ref(qualifiedName:"main"){compare(headRef:"main~1"){aheadBy}}`,
		"foreign commit's URL":        `issue(number:1){timelineItems(first:5){nodes{... on ClosedEvent{closer{... on Commit{url}}}}}}`,
		"foreign commit's ID":         `issue(number:1){timelineItems(first:5){nodes{... on ClosedEvent{closer{... on Node{id}}}}}}`,
		"foreign commit's path":       `issue(number:1){timelineItems(first:5){nodes{... on ClosedEvent{closer{... on UniformResourceLocatable{resourcePath}}}}}}`,
		"an edge no table lists":      `planFeatures{codeowners}`,
	} {
		if g, err := ClassifyGraphQL(inRepo(sel), nil); err == nil {
			t.Errorf("%s: allowed (%+v)", name, g)
		}
	}
}

func TestEdgesInTheRepoAreRead(t *testing.T) {
	t.Parallel()
	for name, sel := range map[string]string{
		"compare branches":  `ref(qualifiedName:"main"){compare(headRef:"feature/x"){aheadBy behindBy}}`,
		"topics":            `repositoryTopics(first:5){nodes{topic{name}}}`,
		"issue type":        `issue(number:1){issueType{id name description color}}`,
		"project status":    `issue(number:1){projectItems(first:5){nodes{project{title} fieldValueByName(name:"Status"){... on ProjectV2ItemFieldSingleSelectValue{optionId name}}}}}`,
		"commit's checks":   `pullRequest(number:1){commits(last:1){nodes{commit{oid url statusCheckRollup{contexts(first:5){nodes{... on CheckRun{name conclusion}}}}}}}}`,
		"release's assets":  `latestRelease{releaseAssets(first:5){nodes{name size}}}`,
		"closing PR":        `issue(number:1){timelineItems(first:5){nodes{... on ClosedEvent{closer{... on PullRequest{number url}}}}}}`,
		"linked PR's title": `issue(number:1){closedByPullRequestsReferences(first:5){nodes{number title repository{nameWithOwner}}}}`,
	} {
		if _, err := ClassifyGraphQL(inRepo(sel), nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEdgeTablesMatchSchema(t *testing.T) {
	t.Parallel()
	s, err := Schema()
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]bool{}
	for _, d := range s.Types {
		for _, f := range d.Fields {
			fields["*."+f.Name] = true
			fields[d.Name+"."+f.Name] = true
		}
	}
	for _, e := range slices.Sorted(maps.Keys(linked)) {
		if !fields[e] {
			t.Errorf("linked names %s, which the schema lacks", e)
		}
		if sameRepo[e] {
			t.Errorf("%s is in both sameRepo and linked", e)
		}
	}
	for name := range filesTypes {
		if s.Types[name] == nil {
			t.Errorf("filesTypes names %s, which the schema lacks", name)
		}
	}
}

// A deny of contents holds over GraphQL too, by path or by object ID.
func TestContentsDenyCoversGraphQL(t *testing.T) {
	t.Parallel()
	repo := gitref.Repo{Owner: "acme", Name: "widgets"}
	deny := &Grants{Reads: func(gitref.Repo) []ReadLayer {
		return []ReadLayer{{From: "acme/widgets", Deny: []string{"contents/secrets/**"}}}
	}}
	for name, c := range map[string]struct {
		body  []byte
		files bool
	}{
		"object":      {inRepo(`object(expression:"HEAD:secrets/x"){... on Blob{text}}`), true},
		"file":        {inRepo(`defaultBranchRef{target{... on Commit{file(path:"secrets/x"){name}}}}`), true},
		"node":        {gql(`{node(id:"B_x"){... on Blob{text}}}`, nil), true},
		"diff hunk":   {inRepo(`pullRequest(number:1){reviewThreads(first:5){nodes{comments(first:5){nodes{path diffHunk}}}}}`), true},
		"comment":     {inRepo(`pullRequest(number:1){reviewThreads(first:5){nodes{comments(first:5){nodes{path body}}}}}`), false},
		"PR template": {inRepo(`pullRequestTemplates{body}`), true},
		"conduct":     {inRepo(`codeOfConduct{body}`), true},
		"PR's title":  {inRepo(`pullRequest(number:1){title}`), false},
	} {
		g, err := ClassifyGraphQL(c.body, deny)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := g.CheckFiles(deny, repo); (err != nil) != c.files {
			t.Errorf("%s with a deny: %v", name, err)
		}
		if err := g.CheckFiles(nil, repo); err != nil {
			t.Errorf("%s with no deny: %v", name, err)
		}
	}
}

func TestGraphQLSearchAnswer(t *testing.T) {
	t.Parallel()
	const q = `query($q:String!){s:search(query:$q,type:ISSUE,first:5){issueCount n:nodes{...I} e:edges{r:node{...I}}}} fragment I on Issue{title}`
	g, err := ClassifyGraphQL(gql(q, map[string]any{"q": "repo:acme/widgets"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(g.Body), resultRepo); n != 4 || !slices.Contains(g.Strip, resultRepo) {
		t.Fatalf("asked for %d repos, strip %v: %s", n, g.Strip, g.Body)
	}
	if _, err := ClassifyGraphQL(g.Body, nil); err != nil {
		t.Fatalf("reclassified: %v", err)
	}
	const ours, theirs = `{"title":"a","hallpassRepo":{"nameWithOwner":"Acme/Widgets"}}`, `{"title":"b","hallpassRepo":{"nameWithOwner":"acme/secret"}}`
	for answer, ok := range map[string]bool{
		`{"data":{"s":{"n":[` + ours + `],"e":[{"r":` + ours + `}]}}}`: true,
		`{"data":{"s":{"n":[` + ours + `,` + theirs + `]}}}`:           false,
		`{"data":{"s":{"e":[{"r":` + theirs + `}]}}}`:                  false,
		`{"data":{"s":{"n":[{"title":"a"}]}}}`:                         false,
		`{"data":{"s":{"n":[null]}}}`:                                  true,
		`{"data":null,"errors":[{"message":"x"}]}`:                     true,
		`[]`: false,
	} {
		var v any
		if err := json.Unmarshal([]byte(answer), &v); err != nil {
			t.Fatal(err)
		}
		if err := g.Answer(v); (err == nil) != ok {
			t.Errorf("%s: %v", answer, err)
		} else if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("the refusal names the other repo: %v", err)
		}
	}
}

// A client can't answer the broker's question itself, like with a private
// repo's description that names an allowed one.
func TestSearchAliasCantBeForged(t *testing.T) {
	t.Parallel()
	for name, sel := range map[string]string{
		"another field of the repo": `... on Issue{title hallpassRepo:repository{nameWithOwner:description}}`,
		"another object":            `... on Issue{title hallpassRepo:author{login}}`,
		"a scalar":                  `... on Issue{hallpassRepo:title}`,
		"behind a directive":        `... on Issue{hallpassRepo:repository @skip(if:true){nameWithOwner}}`,
	} {
		if _, err := ClassifyGraphQL(gql(`{search(query:"repo:acme/widgets",type:ISSUE,first:5){nodes{`+sel+`}}}`, nil), nil); err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
	// The broker still asks of PRs when the client asked it only of issues.
	g, err := ClassifyGraphQL(gql(`{search(query:"repo:acme/widgets",type:ISSUE,first:5){nodes{... on Issue{hallpassRepo:repository{nameWithOwner}}}}}`, nil), nil)
	if err != nil || strings.Count(string(g.Body), resultRepo) != 2 {
		t.Errorf("%v", err)
	}
}

// A client's own question about issues, one behind a condition, and a fragment
// shared by two searches all leave every result asked for its repo.
func TestSearchAsksEveryResult(t *testing.T) {
	t.Parallel()
	const theirs = `{"title":"b","hallpassRepo":{"nameWithOwner":"acme/secret"}}`
	for name, q := range map[string]string{
		"asked of issues only": `{a:search(query:"repo:acme/widgets",type:ISSUE,first:5){nodes{... on Issue{hallpassRepo:repository{nameWithOwner}} ... on PullRequest{title}}}}`,
		"asked on a condition": `{a:search(query:"repo:acme/widgets",type:ISSUE,first:5){nodes{... on PullRequest @skip(if:true){hallpassRepo:repository{nameWithOwner}} ... on PullRequest{title}}}}`,
		"shared by two searches": `{b:search(query:"repo:acme/widgets",type:ISSUE,first:5){...R} a:search(query:"repo:acme/widgets is:pr",type:ISSUE,first:5){...R}}
			fragment R on SearchResultItemConnection{nodes{... on PullRequest{title}}}`,
	} {
		g, err := ClassifyGraphQL(gql(q, nil), nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, typ := range []string{"Issue", "PullRequest"} {
			ask := regexp.MustCompile(`\.\.\. on ` + typ + ` \{\s*hallpassRepo: repository \{`)
			var sent struct{ Query string }
			if err := json.Unmarshal(g.Body, &sent); err != nil {
				t.Fatal(err)
			}
			if !ask.MatchString(sent.Query) {
				t.Errorf("%s: no question asked of a %s in %s", name, typ, sent.Query)
			}
		}
		var v any
		if err := json.Unmarshal([]byte(`{"data":{"a":{"nodes":[`+theirs+`]}}}`), &v); err != nil {
			t.Fatal(err)
		}
		if g.Answer(v) == nil {
			t.Errorf("%s: a result from another repo passed", name)
		}
	}
}

func TestSearchGrammarGaps(t *testing.T) {
	t.Parallel()
	for _, q := range []string{`repo:acme/widgets OR"x"`, `repo:acme/widgets "x"OR y`, `repo:acme/widgets OR/x/`, `path: repo:acme/widgets`,
		`path: REPO:acme/widgets`, `archived: repo:acme/widgets`, `repo:acme/widgets /x/OR secret`, `repo:acme/widgets /x/OR/secret/`, `repo:acme/widgets -/a\/b/or y`} {
		if r, err := searchRepos(q, true); err == nil {
			t.Errorf("%s: allowed for %v", q, r)
		}
	}
	for _, q := range []string{`repo:acme/widgets "this or that"`, `repo:acme/widgets not-found`, `repo:acme/widgets label:"not planned"`} {
		if _, err := searchRepos(q, false); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
	for _, check := range []func(any) error{codeAnswer(gitref.Repo{Owner: "a", Name: "b"}), issueAnswer(gitref.Repo{Owner: "a", Name: "b"})} {
		if check(map[string]any{"total_count": json.Number("7"), "items": []any{}}) == nil {
			t.Error("a count with no results to check passed")
		}
		if err := check(map[string]any{"total_count": json.Number("0"), "items": []any{}}); err != nil {
			t.Error(err)
		}
	}
}

func TestCheckTextAgents(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"@claude fix this", "please ask @Codex to review", "@copilot, try again", "@coderabbitai resolve"} {
		if CheckText(s) == nil {
			t.Errorf("%q allowed", s)
		}
	}
	for _, s := range []string{"Claude wrote this", "the cursor moves", "@claudette looks right"} {
		if err := CheckText(s); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
	}
}
