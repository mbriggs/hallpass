package apipolicy

import (
	"slices"
	"testing"
)

// Every read no policy can open says what harm it would do, since the refusal
// quotes it and the user can't overrule it.
func TestEveryFixedBlockNamesItsHarm(t *testing.T) {
	t.Parallel()
	for name, blocks := range map[string]map[string]string{
		"readFloor": readFloor, "closedTypes": closedTypes, "deniedFields": deniedFields,
	} {
		for what, harm := range blocks {
			if len(harm) < 10 {
				t.Errorf("%s: %s doesn't say what harm it would do", name, what)
			}
		}
	}
}

// Rulesets are readable, but not who gets around them, nor which other repos
// an organization's ruleset covers. rules/branches carries the same objects.
func TestRulesetsHideActorsAndOtherRepos(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"rulesets", "rulesets/7", "rules/branches/main"} {
		d, err := ClassifyREST("GET", "/repos/acme/widgets/"+path, nil, nil)
		r, ok := d.(RepoRead)
		if err != nil || !ok {
			t.Fatalf("%s: %+v, %v", path, d, err)
		}
		for _, k := range []string{"bypass_actors", "dismissal_restriction", "required_reviewers", "repository_name", "repository_id", "repository_property", "organization_property"} {
			if !slices.Contains(r.Upstream.Strip, k) {
				t.Errorf("%s keeps %s", path, k)
			}
		}
	}
}

// CODEOWNERS errors quote the file, so denying any file denies them.
func TestCodeownersErrorsFollowFileDenies(t *testing.T) {
	t.Parallel()
	g := grants(nil, ReadLayer{From: "acme/widgets", Deny: []string{"contents/**"}})
	if _, err := ClassifyREST("GET", "/repos/acme/widgets/codeowners/errors", nil, g); err == nil {
		t.Error("codeowners/errors passes a contents deny")
	}
}
