package apipolicy

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/vektah/gqlparser/v2"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/validator"
	"github.com/vektah/gqlparser/v2/validator/rules"

	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/op"
)

//go:embed schema/github.graphql
var schemaSDL string

var (
	schemaOnce sync.Once
	schema     *ast.Schema
	errSchema  error
)

// Schema is GitHub's public GraphQL schema, embedded at build time.
func Schema() (*ast.Schema, error) {
	schemaOnce.Do(func() {
		schema, errSchema = gqlparser.LoadSchema(&ast.Source{Name: "github.graphql", Input: schemaSDL})
	})
	return schema, errSchema
}

var (
	rulesOnce sync.Once
	rulesSet  *rules.Rules
)

// queryRules are gqlparser's standard checks, less the overlapping-fields
// rule: gh sends queries that select a field twice with different
// nullability, which GitHub accepts. The walker checks every selection
// either way.
func queryRules() *rules.Rules {
	rulesOnce.Do(func() {
		rulesSet = rules.NewDefaultRules()
		rulesSet.RemoveRule("OverlappingFieldsCanBeMerged")
	})
	return rulesSet
}

// NodeUse is a node ID a request names. The broker resolves it, then checks
// it with Check.
type NodeUse struct {
	ID string
	// Types are the GraphQL types the ID may resolve to.
	Types []string
	Write bool
	// Ops are the operations a mutation does to the node. Its repo's config
	// must allow each one.
	Ops []op.Op
	// Authored requires that the token's user wrote the object.
	Authored bool
	// Where names the argument, for refusal messages.
	Where string
}

// Node is what the broker learned about a node ID.
type Node struct {
	Type     string
	Repo     gitref.Repo
	Authored bool
}

// GraphQL is a classified GraphQL request.
type GraphQL struct {
	Mutation bool
	// Fields names the root fields, for the audit log.
	Fields []string
	// Repos are the repos a read names directly. Writes name what they
	// change by node ID.
	Repos []gitref.Repo
	Nodes []NodeUse
	// Body is the request to send GitHub: the checked document printed from
	// the broker's own parse, and the coerced variables.
	Body []byte
	// Answer, when set, checks GitHub's answer before the broker passes it
	// on, and Strip lists the keys to remove from it.
	Answer func(any) error
	Strip  []string
	// files is set when the request may read a repo's files.
	files bool
}

// CheckFiles refuses a request that may read repo's files when the config
// denies reading some of them. The REST deny names paths, and a GraphQL
// request can reach a file by its object ID, so any deny covers them all.
func (g *GraphQL) CheckFiles(grants *Grants, repo gitref.Repo) error {
	if !g.files {
		return nil
	}
	if from := grants.deniesContents(repo); from != "" {
		return errorf("hallpass doesn't read files in %s over GraphQL: the policy for %s denies reading some of them", repo, from)
	}
	return nil
}

// ClassifyGraphQL parses, validates, and walks a GraphQL request. It refuses
// anything that could read outside the repos the request names, or write
// anything outside the mutation table. g adds and removes fields an
// identity read may see; nil means the built-in ones.
func ClassifyGraphQL(body []byte, g *Grants) (*GraphQL, error) {
	s, err := Schema()
	if err != nil {
		return nil, err
	}
	raw, err := decodeStrictObject(body, []string{"query", "variables", "operationName"})
	if err != nil {
		return nil, err
	}
	var query, opName string
	if v, ok := raw["query"]; ok && v != nil {
		q, ok := v.(string)
		if !ok {
			return nil, errorf("malformed GraphQL request")
		}
		query = q
	}
	if v, ok := raw["operationName"]; ok && v != nil {
		n, ok := v.(string)
		if !ok {
			return nil, errorf("malformed GraphQL request")
		}
		opName = n
	}
	var rawVars map[string]any
	if v, ok := raw["variables"]; ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, errorf("malformed GraphQL request")
		}
		rawVars = m
	}
	doc, errs := gqlparser.LoadQueryWithRules(s, query, queryRules())
	if len(errs) > 0 {
		return nil, errorf("hallpass couldn't check this GraphQL request against its copy of GitHub's schema: %s", errs[0].Message)
	}
	if len(doc.Operations) != 1 {
		return nil, errorf("hallpass accepts one GraphQL operation per request")
	}
	op := doc.Operations[0]
	if opName != "" && opName != op.Name {
		return nil, errorf("operationName doesn't match the operation")
	}
	vars, verr := validator.VariableValues(s, op, normalizeNumbers(rawVars))
	if verr != nil {
		return nil, errorf("GraphQL variables: %v", verr)
	}

	w := &walker{schema: s, op: op, vars: vars, g: &GraphQL{}, grants: g}
	switch op.Operation {
	case ast.Query:
		err = w.queryRoot(op.SelectionSet)
	case ast.Mutation:
		w.g.Mutation = true
		err = w.mutationRoot(op.SelectionSet)
	default:
		err = errorf("hallpass doesn't forward GraphQL subscriptions")
	}
	if err != nil {
		return nil, err
	}

	var printed bytes.Buffer
	formatter.NewFormatter(&printed).FormatQueryDocument(doc)
	out := map[string]any{"query": printed.String()}
	if len(vars) > 0 {
		out["variables"] = vars
	}
	if op.Name != "" {
		out["operationName"] = op.Name
	}
	if w.g.Body, err = json.Marshal(out); err != nil {
		return nil, err
	}
	return w.g, nil
}

type view int

const (
	full     view = iota // in a repo the request named
	identity             // possibly elsewhere: names and IDs only
)

type walker struct {
	schema  *ast.Schema
	op      *ast.OperationDefinition
	vars    map[string]any
	varUses map[string]int
	g       *GraphQL
	grants  *Grants
	fields  int
}

const (
	maxDepth  = 25
	maxFields = 5000
)

func (w *walker) queryRoot(set ast.SelectionSet) error {
	return w.eachField(set, 0, func(f *ast.Field) error {
		w.g.Fields = append(w.g.Fields, f.Name)
		args := f.ArgumentMap(w.vars)
		switch f.Name {
		case "__typename", "__type", "__schema", "rateLimit":
			// The schema is public, and rate limits say nothing about repos.
			return nil
		case "repository":
			r, err := gitref.ParseRepo(fmt.Sprint(args["owner"]) + "/" + fmt.Sprint(args["name"]))
			if err != nil {
				return errorf("repository(...): %v", err)
			}
			if err := noRenames(f); err != nil {
				return err
			}
			w.g.Repos = append(w.g.Repos, r)
			return w.selections(f, full, 1)
		case "node", "nodes":
			ids := args["ids"]
			if f.Name == "node" {
				ids = []any{args["id"]}
			}
			list, _ := ids.([]any)
			if len(list) == 0 || len(list) > 100 {
				return errorf("node lookups need 1 to 100 IDs")
			}
			for _, id := range list {
				s, ok := id.(string)
				if !ok || s == "" {
					return errorf("node lookups need string IDs")
				}
				w.g.Nodes = append(w.g.Nodes, NodeUse{ID: s, Types: repoContentTypes(w.schema), Where: f.Name})
			}
			return w.selections(f, full, 1)
		case "viewer":
			return w.selections(f, identity, 1)
		case "search":
			// GitHub ignores repo: in user and repo searches, so only issue
			// searches stay inside the repo.
			q := fmt.Sprint(args["query"])
			switch args["type"] {
			case "ISSUE":
			case "ISSUE_ADVANCED":
				var err error
				if q, err = w.asIssueSearch(f, q); err != nil {
					return err
				}
			default:
				return errorf("hallpass only allows GraphQL searches of type ISSUE or ISSUE_ADVANCED")
			}
			repos, err := searchRepos(q, false)
			if err != nil {
				return err
			}
			w.g.Repos = append(w.g.Repos, repos...)
			if err := w.selections(f, full, 1); err != nil {
				return err
			}
			return w.checkResults(f, repos)
		}
		return errorf("hallpass doesn't allow the GraphQL query field %s", f.Name)
	})
}

// eachField calls fn for each field in set, following fragments.
func (w *walker) eachField(set ast.SelectionSet, depth int, fn func(*ast.Field) error) error {
	if depth > maxDepth {
		return errorf("GraphQL request is nested too deeply")
	}
	for _, sel := range set {
		if err := checkDirectives(sel); err != nil {
			return err
		}
		switch s := sel.(type) {
		case *ast.Field:
			w.fields++
			if w.fields > maxFields {
				return errorf("GraphQL request selects too many fields")
			}
			if err := checkAlias(s); err != nil {
				return err
			}
			if err := fn(s); err != nil {
				return err
			}
		case *ast.InlineFragment:
			if err := w.eachField(s.SelectionSet, depth+1, fn); err != nil {
				return err
			}
		case *ast.FragmentSpread:
			if s.Definition == nil {
				return errorf("unknown fragment %s", s.Name)
			}
			if err := w.eachField(s.Definition.SelectionSet, depth+1, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkDirectives(sel ast.Selection) error {
	var ds ast.DirectiveList
	switch s := sel.(type) {
	case *ast.Field:
		ds = s.Directives
	case *ast.InlineFragment:
		ds = s.Directives
	case *ast.FragmentSpread:
		ds = s.Directives
	}
	for _, d := range ds {
		// Both branches of @include and @skip get checked, whatever their
		// condition.
		if d.Name != "include" && d.Name != "skip" {
			return errorf("hallpass doesn't forward the @%s directive", d.Name)
		}
	}
	return nil
}

// selections walks the fields under f, whose own view is v.
func (w *walker) selections(f *ast.Field, v view, depth int) error {
	if f.Definition == nil {
		return nil
	}
	return w.eachField(f.SelectionSet, depth, func(c *ast.Field) error {
		if c.Name == "__typename" || c.Definition == nil {
			return nil
		}
		child := w.schema.Types[c.Definition.Type.Name()]
		if child == nil {
			return errorf("unknown type for %s", c.Name)
		}
		owner := c.ObjectDefinition.Name
		if harm := deniedFields[owner+"."+c.Name]; harm != "" {
			return errorf("hallpass doesn't let agents read %s.%s: %s", owner, c.Name, harm)
		}
		// The owner is checked as well as the field's type, since a
		// fragment on a node names a type without a field leading to it.
		if harm := cmp.Or(closedTypes[owner], closedTypes[unwrap(w.schema, child).Name]); harm != "" {
			return errorf("hallpass doesn't let agents read %s.%s: %s", owner, c.Name, harm)
		}
		if c.Name == "diffHunk" || filesTypes[owner] || filesTypes[unwrap(w.schema, child).Name] {
			w.g.files = true
		}
		if owner == "Ref" && c.Name == "compare" {
			// GitHub also takes owner:branch here, for a branch in any fork.
			rev, _ := c.ArgumentMap(w.vars)["headRef"].(string)
			if err := checkRev(rev); err != nil {
				return err
			}
		}
		if owner == "Repository" && c.Name == "object" {
			w.g.files = true
			args := c.ArgumentMap(w.vars)
			if expr, ok := args["expression"].(string); ok {
				// git reads ":/text" and ":0:path" with nothing before the
				// colon, so a revision is required there.
				rev, _, _ := strings.Cut(expr, ":")
				if rev == "" {
					return errorf("hallpass needs a full SHA or a ref name before the colon in %q", expr)
				}
				if err := checkRev(rev); err != nil {
					return err
				}
			}
			if oid, ok := args["oid"].(string); ok {
				if err := checkRev(oid); err != nil {
					return err
				}
			}
		}
		if child.Kind == ast.Scalar || child.Kind == ast.Enum {
			if v == identity && !w.identityField(owner, c.Name) {
				key := owner + "." + c.Name
				if CheckField(key) != nil {
					return errorf("hallpass doesn't allow reading %s here, because it may be outside the repo you named", key)
				}
				return errorf("hallpass doesn't allow reading %s here, because it may be outside the repo you named. To allow it everywhere: sudo /opt/hallpass/bin/hallpass policy allow field:%s", key, key)
			}
			return nil
		}
		next, err := w.edgeView(v, c.ObjectDefinition, c.Definition, child)
		if err != nil {
			return err
		}
		return w.selections(c, next, depth+1)
	})
}

// CheckNode decides a resolved node against its use.
func CheckNode(use NodeUse, n Node, allowed func(gitref.Repo) (write bool, ops op.Set, ok bool)) error {
	if !slices.Contains(use.Types, n.Type) {
		return errorf("%s names a %s, which hallpass doesn't allow there", use.Where, n.Type)
	}
	write, ops, ok := allowed(n.Repo)
	switch {
	case !ok:
		return errorf("%s is in %s, which isn't in hallpass's allowlist", use.Where, n.Repo)
	case use.Write && !write:
		return errorf("agents may only read %s", n.Repo)
	case use.Authored && !n.Authored && (n.Type != "Issue" || !slices.Contains(use.Ops, op.IssueEdit) || !ops.Has(op.IssueOthers)):
		return errorf("agents may only change PRs, issues, and comments you wrote")
	}
	// A write that names no operation would pass CheckOps, so refuse it.
	if use.Write && len(use.Ops) == 0 {
		return errorf("hallpass has no operation for %s, so it refuses it", use.Where)
	}
	return CheckOps(use.Ops, ops, n.Repo)
}

// CheckOps refuses the first operation in need that have lacks, with the
// command that would allow it.
func CheckOps(need []op.Op, have op.Set, repo gitref.Repo) error {
	return op.Check(need, have, repo.String())
}

var contentOnce sync.Once
var contentTypes []string

// repoContentTypes lists every object type that's in a repo: what a node
// ID in a read may resolve to. A repository field that takes arguments,
// like User.repository(name:), looks up any repo, so it doesn't count.
func repoContentTypes(s *ast.Schema) []string {
	contentOnce.Do(func() {
		for name, t := range s.Types {
			f := t.Fields.ForName("repository")
			if t.Kind == ast.Object && (name == "Repository" || f != nil && len(f.Arguments) == 0) {
				contentTypes = append(contentTypes, name)
			}
		}
		slices.Sort(contentTypes)
	})
	return contentTypes
}

// noRenames pins repository(owner, name) to the repo of that name.
// followRenames defaults to true, so if an allowed repo was renamed or
// transferred, GitHub would answer for the repo it is now, which the
// allowlist may not cover.
func noRenames(f *ast.Field) error {
	if a := f.Arguments.ForName("followRenames"); a != nil {
		if a.Value.Kind != ast.BooleanValue || a.Value.Raw != "false" {
			return errorf("hallpass only allows repository(followRenames: false)")
		}
		return nil
	}
	f.Arguments = append(f.Arguments, &ast.Argument{Name: "followRenames", Value: &ast.Value{Kind: ast.BooleanValue, Raw: "false"}})
	return nil
}
