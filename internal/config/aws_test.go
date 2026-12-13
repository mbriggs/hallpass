package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAWSProfileValidationAndSnapshot(t *testing.T) {
	valid := AWSProfile{
		Name:     "agent-diagnostics",
		RoleARN:  "arn:aws:iam::664145044548:role/gs-agent-diagnostics",
		Region:   "us-east-1",
		Duration: "15m",
		Secret:   "sealed:/var/db/hallpass/aws-agent-diagnostics.sealed",
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
	if d, err := valid.EffectiveDuration(); err != nil || d != 15*time.Minute {
		t.Fatalf("EffectiveDuration = %v, %v", d, err)
	}
	noDur := valid
	noDur.Duration = ""
	if d, err := noDur.EffectiveDuration(); err != nil || d != DefaultAWSDuration {
		t.Fatalf("default EffectiveDuration = %v, %v", d, err)
	}

	// Valid path-qualified role ARN and gov region.
	pathed := valid
	pathed.RoleARN = "arn:aws-us-gov:iam::123456789012:role/ops/diag-role"
	pathed.Region = "us-gov-west-1"
	pathed.Duration = "30m"
	if err := pathed.Validate(); err != nil {
		t.Fatalf("pathed gov profile rejected: %v", err)
	}

	badCases := []struct {
		name string
		mod  func(*AWSProfile)
	}{
		{"empty name", func(p *AWSProfile) { p.Name = "" }},
		{"slash in name", func(p *AWSProfile) { p.Name = "../evil" }},
		{"leading dash", func(p *AWSProfile) { p.Name = "-flag" }},
		{"too long name", func(p *AWSProfile) { p.Name = strings.Repeat("a", 65) }},
		{"bad role arn prefix", func(p *AWSProfile) { p.RoleARN = "arn:aws:sts::664145044548:role/foo" }},
		{"bad account digits", func(p *AWSProfile) { p.RoleARN = "arn:aws:iam::66414:role/foo" }},
		{"dotdot in role path", func(p *AWSProfile) { p.RoleARN = "arn:aws:iam::664145044548:role/a/../b" }},
		{"bad region", func(p *AWSProfile) { p.Region = "us-east-1.evil.com" }},
		{"duration too short", func(p *AWSProfile) { p.Duration = "5m" }},
		{"duration too long", func(p *AWSProfile) { p.Duration = "2h" }},
		{"sub-second duration", func(p *AWSProfile) { p.Duration = "15m500ms" }},
		{"bad secret ref", func(p *AWSProfile) { p.Secret = "/no/backend" }},
	}
	for _, tc := range badCases {
		p := valid
		tc.mod(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}

	// Duplicate profile rejected by Config.Validate.
	cfg := &Config{AWS: []AWSProfile{valid, valid}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected duplicate aws profile error")
	}

	// Write + Load round trip + Snapshot isolation.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "hallpass.toml")
	cfg = &Config{
		UIDs:   []uint32{501},
		AWS:    []AWSProfile{valid},
		STSURL: "http://127.0.0.1:9999",
	}
	if err := cfg.Write(cfgPath); err != nil {
		t.Fatalf("Write: %v", err)
	}
	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	snap := loaded.Snapshot()
	// Mutating loaded config must not affect snapshot.
	loaded.AWS[0].Region = "eu-west-1"
	got, ok := snap.AWSProfile("agent-diagnostics")
	if !ok || got.Region != "us-east-1" || snap.STSURL() != "http://127.0.0.1:9999" {
		t.Fatalf("snapshot mismatch: ok=%v got=%+v sts=%q", ok, got, snap.STSURL())
	}
	if len(snap.AWSProfiles()) != 1 {
		t.Fatalf("AWSProfiles len = %d", len(snap.AWSProfiles()))
	}
}

func FuzzValidAWSProfileName(f *testing.F) {
	f.Add("agent-diagnostics")
	f.Add("../etc/passwd")
	f.Add("-flag")
	f.Add("")
	f.Add("prod_v1.2")
	f.Fuzz(func(t *testing.T, s string) {
		if !ValidAWSProfileName(s) {
			return
		}
		if s == "" || len(s) > 64 || strings.ContainsAny(s, "/\\ \t\r\n:") {
			t.Fatalf("accepted unsafe profile name: %q", s)
		}
	})
}
