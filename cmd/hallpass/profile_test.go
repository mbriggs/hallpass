package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/mbriggs/hallpass/internal/config"
)

func TestTakeProfile(t *testing.T) {
	t.Setenv("HALLPASS_PROFILE", "")
	for _, c := range []struct {
		argv    []string
		profile string
		rest    []string
		env     string
		ok      bool
	}{
		{[]string{"allow", "a/b"}, "", []string{"allow", "a/b"}, "", true},
		{[]string{"--profile", "ci", "allow", "a/b"}, "ci", []string{"allow", "a/b"}, "", true},
		{[]string{"--profile=ci", "status"}, "ci", []string{"status"}, "ci", true},
		{[]string{"--profile", "ci"}, "", nil, "", false},
		{[]string{"--profile", "Bad/Name", "allow"}, "", nil, "", false},
		// Credentials belong to the machine, not to a profile.
		{[]string{"--profile", "ci", "login"}, "", nil, "", false},
		{[]string{"--version"}, "", []string{"--version"}, "", true},
	} {
		t.Setenv("HALLPASS_PROFILE", "")
		profile, rest, err := takeProfile(c.argv)
		if (err == nil) != c.ok || profile != c.profile || !slices.Equal(rest, c.rest) || os.Getenv("HALLPASS_PROFILE") != c.env {
			t.Errorf("%v: %q %v %v, env %q", c.argv, profile, rest, err, os.Getenv("HALLPASS_PROFILE"))
		}
	}
	// Falling back to the top level's sockets would be another policy.
	t.Setenv("HALLPASS_PROFILE", "../x")
	if _, _, err := takeProfile([]string{"status"}); err == nil {
		t.Error("a bad HALLPASS_PROFILE passed")
	}
}

func TestParseProfile(t *testing.T) {
	t.Parallel()
	p, err := parseProfile([]string{"ci", "--uid", "2001", "--uid", "2002", "--aws", "diag", "--signing"})
	if err != nil || p.Name != "ci" || !slices.Equal(p.UIDs, []uint32{2001, 2002}) || !p.Signing || p.SharedUID || !slices.Equal(p.AWS, []string{"diag"}) {
		t.Errorf("%+v, %v", p, err)
	}
	for _, args := range [][]string{{"ci"}, {"--uid", "1"}, {"ci", "--uid", "-1"}, {"default", "--uid", "1"}} {
		if _, err := parseProfile(args); err == nil {
			t.Errorf("%v passed", args)
		}
	}
}

// Advice for one profile's policy must not change another's.
func TestAdviceNamesTheProfile(t *testing.T) {
	t.Parallel()
	_, err := editPolicy(&config.Config{}, "ci", "allow", "acme/widgets", []config.Grant{"labels"})
	if err == nil || !strings.Contains(err.Error(), "--profile ci allow acme/widgets") {
		t.Errorf("got %v", err)
	}
}

func TestProfileDoesntTakeMachineCommands(t *testing.T) {
	t.Parallel()
	for _, cmd := range [][]string{{"aws", "add", "x"}, {"aws", "remove", "x"}, {"login"}, {"profile", "list"}} {
		if _, _, err := takeProfile(append([]string{"--profile", "ci"}, cmd...)); err == nil || !strings.Contains(err.Error(), "doesn't take --profile") {
			t.Errorf("%v: %v", cmd, err)
		}
	}
}
