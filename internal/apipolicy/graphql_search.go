package apipolicy

import (
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"

	"github.com/mbriggs/hallpass/internal/gitref"
)

// asIssueSearch rewrites an ISSUE_ADVANCED search, which gh sends for
// pr list --search and issue list --label/--search, into the ISSUE search
// for simple queries. Grouped expressions retain their original grammar. Rewriting a variable changes it for every
// place the query reads it, so a variable rewritten here must appear nowhere
// else in the operation.
func (w *walker) asIssueSearch(f *ast.Field, q string) (string, error) {
	// Keep grouping and quoted expressions in the advanced grammar.
	if strings.Contains(q, `"`) || boolean.MatchString(q) || strings.Count(q, "(") > 1 || (strings.Contains(q, "(") && !strings.HasPrefix(q, "( ")) {
		return q, nil
	}
	q, err := plainIssueQuery(q)
	if err != nil {
		return "", err
	}
	if err := w.setArg(f, "query", q); err != nil {
		return "", err
	}
	if err := w.setArg(f, "type", "ISSUE"); err != nil {
		return "", err
	}
	return q, nil
}

// setArg replaces a string or enum argument's value, in the variable when
// the argument is one.
func (w *walker) setArg(f *ast.Field, name, value string) error {
	a := f.Arguments.ForName(name)
	if a.Value.Kind == ast.Variable {
		uses, err := w.countVarUses()
		if err != nil {
			return err
		}
		if uses[a.Value.Raw] != 1 {
			return errorf("hallpass can't rewrite $%s for an ISSUE_ADVANCED search because it is used more than once", a.Value.Raw)
		}
		w.vars[a.Value.Raw] = value
		return nil
	}
	a.Value.Raw = value
	return nil
}

// countVarUses counts how many times each variable is referenced in w.op,
// following fragment spreads, arguments, directives, lists, and input objects.
func (w *walker) countVarUses() (map[string]int, error) {
	if w.varUses != nil {
		return w.varUses, nil
	}
	uses := map[string]int{}
	fields := 0
	var countVal func(*ast.Value)
	countVal = func(v *ast.Value) {
		if v == nil {
			return
		}
		if v.Kind == ast.Variable {
			uses[v.Raw]++
			return
		}
		for _, c := range v.Children {
			countVal(c.Value)
		}
	}
	countArgs := func(args ast.ArgumentList) {
		for _, a := range args {
			countVal(a.Value)
		}
	}
	countDirs := func(dirs ast.DirectiveList) {
		for _, d := range dirs {
			countArgs(d.Arguments)
		}
	}
	var walk func(ast.SelectionSet, int) error
	walk = func(set ast.SelectionSet, depth int) error {
		if depth > maxDepth {
			return errorf("GraphQL request is nested too deeply")
		}
		for _, sel := range set {
			switch s := sel.(type) {
			case *ast.Field:
				fields++
				if fields > maxFields {
					return errorf("GraphQL request selects too many fields")
				}
				countDirs(s.Directives)
				countArgs(s.Arguments)
				if len(s.SelectionSet) > 0 {
					if err := walk(s.SelectionSet, depth+1); err != nil {
						return err
					}
				}
			case *ast.InlineFragment:
				countDirs(s.Directives)
				if err := walk(s.SelectionSet, depth+1); err != nil {
					return err
				}
			case *ast.FragmentSpread:
				countDirs(s.Directives)
				if s.Definition == nil {
					return errorf("unknown fragment %s", s.Name)
				}
				countDirs(s.Definition.Directives)
				if err := walk(s.Definition.SelectionSet, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	countDirs(w.op.Directives)
	if err := walk(w.op.SelectionSet, 0); err != nil {
		return nil, err
	}
	w.varUses = uses
	return uses, nil
}

// plainIssueQuery removes the "( terms ) " wrapper gh puts around a search.
// An ISSUE search reads a qualifier right after the parenthesis as text, so
// ( is:merged ) would find nothing. Any other parenthesis is refused, and so
// is a term ending in a colon, which could take the repo: after it as its
// value once the wrapper is gone.
func plainIssueQuery(q string) (string, error) {
	if s, ok := strings.CutPrefix(q, "( "); ok {
		if inner, after, ok := strings.Cut(s, " ) "); ok {
			q = inner + " " + after
		}
	}
	if strings.ContainsAny(q, "()") {
		return "", errorf("hallpass doesn't allow parentheses in an advanced search")
	}
	for tok := range strings.FieldsSeq(q) {
		if strings.HasSuffix(tok, ":") {
			return "", errorf("hallpass doesn't allow a search term ending in a colon (%s)", tok)
		}
	}
	return q, nil
}

// resultRepo is the alias under which the broker asks which repo each search
// result is in. checkAlias keeps a client from using it for anything else.
const resultRepo = "hallpassRepo"

// checkAlias refuses a field that takes the broker's alias unless it asks
// exactly what the broker does, so nothing else can answer in its place.
func checkAlias(f *ast.Field) error {
	if f.Alias != resultRepo {
		return nil
	}
	if f.Name == "repository" && len(f.Arguments) == 0 && len(f.Directives) == 0 && len(f.SelectionSet) == 1 {
		if c, ok := f.SelectionSet[0].(*ast.Field); ok && c.Name == "nameWithOwner" && c.Alias == c.Name && len(c.Directives) == 0 {
			return nil
		}
	}
	return errorf("hallpass uses the alias %s itself. Use another", resultRepo)
}

// checkResults makes the request ask for each result's repo, and has the
// broker refuse the answer if one isn't in repos, however GitHub read the
// query. A count selected without results has only searchRepos to confine it.
func (w *walker) checkResults(search *ast.Field, repos []gitref.Repo) error {
	var paths [][]string
	err := w.eachField(search.SelectionSet, 1, func(f *ast.Field) error {
		switch f.Name {
		case "nodes":
			askRepo(f)
			paths = append(paths, []string{search.Alias, f.Alias})
		case "edges":
			return w.eachField(f.SelectionSet, 2, func(n *ast.Field) error {
				if n.Name == "node" {
					askRepo(n)
					paths = append(paths, []string{search.Alias, f.Alias, n.Alias})
				}
				return nil
			})
		}
		return nil
	})
	if err != nil || len(paths) == 0 {
		return err
	}
	prev := w.g.Answer
	w.g.Strip = []string{resultRepo}
	w.g.Answer = func(v any) error {
		if prev != nil {
			if err := prev(v); err != nil {
				return err
			}
		}
		m, ok := v.(map[string]any)
		if !ok {
			return errorf("GitHub's answer to a search wasn't an object")
		}
		for _, p := range paths {
			if !resultsIn(m["data"], p, repos) {
				return errorf("GitHub answered a search in %s with a result from another repo, so hallpass refused the whole answer. Check for renamed repositories", repos)
			}
		}
		return nil
	}
	return nil
}

// askRepo adds the result's repo to what f selects, for each type an issue
// search returns that f doesn't already ask it of. checkAlias has passed
// everything under f by now, so a selection with the broker's alias, on that
// type and under no directive, asks just what the broker would.
func askRepo(f *ast.Field) {
	for _, typ := range []string{"Issue", "PullRequest"} {
		if slices.ContainsFunc(f.SelectionSet, func(s ast.Selection) bool {
			in, ok := s.(*ast.InlineFragment)
			if !ok || in.TypeCondition != typ || len(in.Directives) > 0 {
				return false
			}
			return slices.ContainsFunc(in.SelectionSet, func(s ast.Selection) bool {
				c, ok := s.(*ast.Field)
				return ok && c.Alias == resultRepo
			})
		}) {
			continue
		}
		f.SelectionSet = append(f.SelectionSet, &ast.InlineFragment{
			TypeCondition: typ,
			SelectionSet: ast.SelectionSet{&ast.Field{
				Alias: resultRepo, Name: "repository",
				SelectionSet: ast.SelectionSet{&ast.Field{Alias: "nameWithOwner", Name: "nameWithOwner"}},
			}},
		})
	}
}

// resultsIn reports whether every result at path is in repos. GitHub leaves
// out a field that @skip or @include turned off, and answers null for one it
// couldn't read, so neither holds a result.
func resultsIn(v any, path []string, repos []gitref.Repo) bool {
	if v == nil {
		return true
	}
	if list, ok := v.([]any); ok {
		for _, e := range list {
			if !resultsIn(e, path, repos) {
				return false
			}
		}
		return true
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	if len(path) > 0 {
		return resultsIn(m[path[0]], path[1:], repos)
	}
	r, _ := m[resultRepo].(map[string]any)
	name, _ := r["nameWithOwner"].(string)
	return searched(repos, name)
}
