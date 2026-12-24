package main

import (
	"slices"
	"testing"
	"time"

	"github.com/mbriggs/hallpass/internal/config"
)

func TestParseGrant(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"acme/widgets", "pr.merge", "read:environments", "--for", "2h"},
		{"--for", "2h", "https://github.com/acme/widgets", "pr.merge", "read:environments"},
	} {
		g, last, err := parseGrant(args)
		if err != nil || g.Repo != "acme/widgets" || last != 2*time.Hour || !slices.Equal(g.Allow, []config.Grant{"pr.merge", "read:environments"}) {
			t.Errorf("%v: %+v, %v, %v", args, g, last, err)
		}
	}
	for _, args := range [][]string{{}, {"acme/*", "pr.merge", "--for", "1h"}, {"acme/widgets", "pr.merge", "--for", "soon"}, {"acme/widgets", "pr.merge", "--for", "-1d"}, {"acme/widgets", "--bad"}} {
		if _, _, err := parseGrant(args); err == nil {
			t.Errorf("%v passed", args)
		}
	}
}

func TestParseSpan(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]time.Duration{"30m": 30 * time.Minute, "2h": 2 * time.Hour, "7d": 7 * 24 * time.Hour} {
		if got, err := parseSpan(s); err != nil || got != want {
			t.Errorf("%s: %v, %v", s, got, err)
		}
	}
}
