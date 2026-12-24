package apipolicy

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mbriggs/hallpass/internal/gitref"
)

// scopes finds the qualifiers that pick which repos a search covers,
// wherever they appear, quoted or not, and with any non-alphanumeric
// character before them, so a query GitHub splits differently from the
// broker still names only repositories the broker checked.
var scopes = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(repo|org|user|owner):`)

// boolean finds an operator, which may run straight into what follows it, as
// in OR"x" or OR/x/.
var boolean = regexp.MustCompile(`(?i)(^|[ ()])(or|and|not)($|[^a-z0-9_-])`)

// phrase matches a quoted phrase, whose words aren't operators.
var phrase = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// regex matches a code search regular expression, whose words aren't
// operators either, though one may follow it directly, as in /x/OR. It
// starts a term, so a path like src/or/main.go isn't one.
var regex = regexp.MustCompile(`^(-?)/(?:[^/\\]|\\.)*/`)

// codeQualifier is a code search qualifier with its value missing. Code
// search takes other words ending in a colon as text.
var codeQualifier = regexp.MustCompile(`(?i)^-?(extension|filename|fork|in|is|archived|language|path|size|symbol|content):$`)

// Only top-level, standalone qualifiers can constrain the entire search.
// Count raw scopes separately so a qualifier hidden in a phrase, negation,
// or nested expression cannot silently change which repos GitHub searches.
func searchRepos(q string, code bool) ([]gitref.Repo, error) {
	if !utf8.ValidString(q) {
		return nil, errorf("hallpass doesn't allow a search that isn't valid UTF-8")
	}
	for _, c := range q {
		if c != ' ' && (unicode.IsSpace(c) || unicode.IsControl(c) || unicode.Is(unicode.Cf, c)) {
			return nil, errorf("hallpass allows only plain spaces between search terms")
		}
	}
	hint := "add repo:OWNER/NAME"
	if code {
		hint += " (gh search code --repo OWNER/NAME)"
	}
	raw := scopes.FindAllStringSubmatch(q, -1)
	for _, m := range raw {
		if !strings.EqualFold(m[1], "repo") {
			return nil, errorf("hallpass doesn't allow %s: in a search; %s", strings.ToLower(m[1]), hint)
		}
		if m[0] != "repo:" && m[0] != " repo:" && (!code || !strings.EqualFold(strings.TrimPrefix(m[0], " "), "repo:")) {
			return nil, errorf("hallpass needs repo: in lowercase, at the start or after a space, outside quotes")
		}
	}
	var repos []gitref.Repo
	depth, start := 0, 0
	quoted, inRegex := false, false
	for i := 0; i <= len(q); i++ {
		c := byte(' ')
		if i < len(q) {
			c = q[i]
		}
		if c == '\\' {
			if !quoted || i+1 >= len(q) || (q[i+1] != '"' && q[i+1] != '\\') {
				return nil, errorf("unsupported search escape")
			}
			i++
			continue
		}
		if code && !quoted && c == '/' && (i == 0 || !midPath(q[i-1])) {
			inRegex = true
		}
		// GitHub reads these as text inside a /regex/, where one could hide
		// an OR from the checks below. Where the regex ends is GitHub's to
		// say, so none may follow its start.
		if inRegex && (c == '"' || c == '(' || c == ')') {
			return nil, errorf("hallpass doesn't allow quotes or parentheses in or after a /regex/; put quoted phrases before it")
		}
		if c == '"' {
			quoted = !quoted
			continue
		}
		if quoted || (c != ' ' && c != '(' && c != ')') {
			continue
		}
		term := q[start:i]
		if strings.HasSuffix(term, ":") && (!code || codeQualifier.MatchString(term)) && strings.HasPrefix(strings.ToLower(strings.TrimLeft(q[i:], " ")), "repo:") {
			return nil, errorf("a search qualifier needs a value before the next term")
		}
		words := phrase.ReplaceAllString(term, " ")
		if code {
			words = regex.ReplaceAllString(words, "$1 ")
		}
		if depth == 0 && boolean.MatchString(words) {
			return nil, errorf("group boolean operators in parentheses outside repo: qualifiers")
		}
		if depth == 0 && strings.HasPrefix(strings.ToLower(term), "repo:") {
			if c != ' ' || strings.Contains(term, "\"") {
				return nil, errorf("use repo:OWNER/NAME outside quotes as a separate term")
			}
			name := term[5:]
			repo, err := gitref.ParseRepo(name)
			if err != nil {
				return nil, err
			}
			if repo.String() != name {
				return nil, errorf("hallpass needs repo:OWNER/NAME exactly, not repo:%s", name)
			}
			repos = append(repos, repo)
		}
		if c == '(' {
			depth++
		}
		if c == ')' {
			depth--
		}
		if depth < 0 {
			return nil, errorf("unbalanced search parentheses")
		}
		start = i + 1
	}
	if quoted {
		return nil, errorf("hallpass doesn't allow a search with an unclosed quote")
	}
	if depth != 0 {
		return nil, errorf("unbalanced search parentheses")
	}
	if len(raw) != len(repos) {
		return nil, errorf("put repo:OWNER/NAME outside quotes and groups")
	}
	if len(repos) == 0 {
		return nil, errorf("hallpass needs a scoped search; %s", hint)
	}
	return repos, nil
}

// midPath reports whether a slash after c is part of a path or glob, like
// cmd/main.go or **/x, and so doesn't start a /regex/.
func midPath(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_.*/", c) >= 0
}

func searched(repos []gitref.Repo, name string) bool {
	for _, r := range repos {
		if strings.EqualFold(name, r.String()) {
			return true
		}
	}
	return false
}

// codeAnswer checks GitHub's answer to a code search confined to repo:
// every result must be a file in repo, whatever GitHub made of the query.
// The broker refuses the whole answer otherwise. The refusal doesn't name
// the other repo, which may be a private one the allowlist doesn't cover.
func codeAnswer(repos ...gitref.Repo) func(any) error {
	return func(v any) error {
		m, _ := v.(map[string]any)
		items, ok := m["items"].([]any)
		if !ok {
			return errorf("GitHub's answer to a code search had no list of results")
		}
		if err := countOnly(m, items); err != nil {
			return err
		}
		for _, it := range items {
			item, _ := it.(map[string]any)
			r, _ := item["repository"].(map[string]any)
			if name, _ := r["full_name"].(string); !searched(repos, name) {
				return errorf("GitHub answered a code search in %s with a result from another repo, so hallpass refused the whole answer. Check for renamed repositories", repos)
			}
		}
		return nil
	}
}

// countOnly refuses an answer that counts results but shows none, like a page
// past the last, since nothing in it says which repos were counted.
func countOnly(m map[string]any, items []any) error {
	n, _ := m["total_count"].(json.Number)
	if len(items) == 0 && n != "" && n != "0" {
		return errorf("GitHub counted search results but showed none, so hallpass can't check which repos they're in. Ask for an earlier page")
	}
	return nil
}

// issueAnswer checks GitHub's answer to an issue or PR search confined to
// repo, as codeAnswer does for code: every result must be in repo, however
// GitHub read the query.
func issueAnswer(repos ...gitref.Repo) func(any) error {
	return func(v any) error {
		m, _ := v.(map[string]any)
		items, ok := m["items"].([]any)
		if !ok {
			return errorf("GitHub's answer to a search had no list of results")
		}
		if err := countOnly(m, items); err != nil {
			return err
		}
		for _, it := range items {
			item, _ := it.(map[string]any)
			url, _ := item["repository_url"].(string)
			if _, name, ok := strings.CutLast(url, "/repos/"); !ok || !searched(repos, name) {
				return errorf("GitHub answered a search in %s with a result from another repo, so hallpass refused the whole answer. Check for renamed repositories", repos)
			}
		}
		return nil
	}
}

// deniesContents names the config layer that denies a contents read in
// repo, or "". Code search would reach those files, and whether a search
// is refused or comes back empty would tell what they hold, so a repo with
// such a deny can't be searched at all.
func (g *Grants) deniesContents(repo gitref.Repo) string {
	if g == nil || g.Reads == nil {
		return ""
	}
	for _, l := range g.Reads(repo) {
		if l.deniesContents() {
			return l.From
		}
	}
	return ""
}

func (l ReadLayer) deniesContents() bool {
	return slices.ContainsFunc(l.Deny, func(p string) bool { return p == "contents" || strings.HasPrefix(p, "contents/") })
}
