package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/mbriggs/hallpass/internal/config"
)

func collectionConfig() *config.Config {
	return &config.Config{
		Collections: []config.Collection{{Name: "base", Allow: []config.Grant{"labels"}}},
		Repos:       []config.Repo{{Match: "acme/*"}, {Match: "acme/site", Collections: []string{"base"}}},
		Profiles:    []config.Profile{{Name: "ci", UIDs: []uint32{2001}, Repos: []config.Repo{{Match: "acme/site"}}}},
	}
}

func TestCollectionCommands(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		profile string
		args    []string
		want    string // in the review, or the error
	}{
		{"", []string{"add", "new"}, "New collection new: empty"},
		{"", []string{"add", "base"}, "already a collection"},
		{"", []string{"remove", "base"}, "still uses"},
		{"", []string{"allow", "base", "pr.merge"}, "+ may merge PRs"},
		{"", []string{"allow", "base", "pr.merge"}, "\nAGENTS GAIN:\n  acme/site: pr.merge\n1 in all.\n"},
		{"", []string{"deny", "base", "pr.create"}, "\nAgents gain nothing.\n"},
		{"", []string{"deny", "base", "labels"}, "- allow labels"},
		{"", []string{"reset", "base", "labels"}, "- may no longer"},
		{"", []string{"protect", "base", "infra"}, "- now protected from pushes: infra"},
		{"", []string{"allow", "base", "nonsense"}, "no operation is named"},
		{"", []string{"allow", "gone", "labels"}, "no collection is named"},
		{"", []string{"use", "base", "acme/*"}, "every current and future repo"},
		{"ci", []string{"use", "base", "acme/site"}, "acme/site in profile ci will use: base"},
		{"", []string{"use", "base", "acme/site"}, "This changes nothing."},
		{"", []string{"drop", "base", "acme/site"}, "acme/site will use: none"},
		{"", []string{"drop", "base", "acme/other"}, "doesn't use"},
	} {
		if err := checkCollectionArgs(tt.profile, tt.args); err != nil {
			t.Fatal(err)
		}
		cfg := collectionConfig()
		plan, err := collectionPlan(cfg, tt.profile, tt.args[0], tt.args[1], tt.args[2:])
		got := ""
		if err == nil {
			var after *config.Config
			if after, err = plan.Apply(cfg); err == nil {
				got, err = review(cfg, after)
			}
		}
		if err != nil {
			got = err.Error()
		}
		if !strings.Contains(got, tt.want) {
			t.Errorf("%v: got %q, want %q", tt.args, got, tt.want)
		}
	}
	if checkCollectionArgs("ci", []string{"add", "x"}) == nil {
		t.Error("collection add took a profile")
	}
}

// A path can hold characters that would hide the rest of the review.
func TestReviewQuotesHiddenCharacters(t *testing.T) {
	t.Parallel()
	cfg := collectionConfig()
	after, err := (&config.Plan{Collections: []config.Collection{{Name: "base", ProtectedPaths: []string{"a\u202eb"}}}}).Apply(cfg)
	if err != nil {
		t.Fatal(err)
	}
	text, err := review(cfg, after)
	if err != nil || strings.Contains(text, "\u202e") || !strings.Contains(text, `\u202e`) {
		t.Errorf("%v\n%s", err, text)
	}
}

func TestConfirmDefaultsToNo(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]bool{"": false, "\n": false, "n\n": false, "y\n": true, "YES\n": true} {
		if saidYes(strings.NewReader(in)) != want {
			t.Errorf("%q", in)
		}
	}
}

func TestConfigView(t *testing.T) {
	t.Parallel()
	v, err := viewConfig(collectionConfig())
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("a list is null: %s", b)
	}
	site := v.Policies[0].Repos[1]
	if !slices.Contains(site.Operations, decisionView{"labels", true, "the base collection on acme/site"}) {
		t.Errorf("%+v", site.Operations)
	}
	if len(v.Policies) != 2 || v.Policies[1].Profile != "ci" || len(v.Collections[0].UsedBy) != 1 {
		t.Errorf("%s", b)
	}
}

// A profile's OWNER/* covers a repo that the top level protects paths in, and
// nothing in the profile names it.
func TestConfigViewShowsCoveredRepos(t *testing.T) {
	t.Parallel()
	cfg := collectionConfig()
	cfg.ProtectedBranches = []string{"main"}
	cfg.Repos[1].ProtectedPaths = []string{"infra"}
	cfg.Profiles[0].Repos = []config.Repo{{Match: "acme/*"}}
	cfg.Profiles[0].ProtectedBranches = []string{"release/*"}
	v, err := viewConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ci := v.Policies[1]
	if len(ci.Repos) != 2 || ci.Repos[1].Match != "acme/site" || ci.Repos[1].CoveredBy != "acme/*" || len(ci.Repos[1].Paths) != 1 {
		t.Errorf("%+v", ci.Repos)
	}
	if len(ci.Branches) != 2 || ci.Branches[1].From != "profile ci" {
		t.Errorf("%+v", ci.Branches)
	}
}
