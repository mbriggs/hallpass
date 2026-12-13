package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mbriggs/hallpass/internal/awssts"
	"github.com/mbriggs/hallpass/internal/broker"
	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/keys"
)

func TestParseAWSSourceInput(t *testing.T) {
	// Version 1 JSON.
	c, err := parseAWSSourceInput([]byte(`{"Version":1,"AccessKeyId":"AKIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`))
	if err != nil {
		t.Fatalf("JSON parse failed: %v", err)
	}
	if c.AccessKeyID != "AKIAIOSFODNN7EXAMPLE" {
		t.Fatalf("AccessKeyID = %q", c.AccessKeyID)
	}
	c.Close()

	// Two-line plaintext stdin.
	c, err = parseAWSSourceInput([]byte("AKIAIOSFODNN7EXAMPLE\nwJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"))
	if err != nil {
		t.Fatalf("two-line parse failed: %v", err)
	}
	if string(c.SecretAccessKey) != "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" {
		t.Fatalf("SecretAccessKey = %q", c.SecretAccessKey)
	}
	c.Close()

	for _, bad := range []string{"", "AKIAIOSFODNN7EXAMPLE\n", "{bad json"} {
		if _, err := parseAWSSourceInput([]byte(bad)); err == nil {
			t.Errorf("parseAWSSourceInput(%q) succeeded, want error", bad)
		}
	}
}

func TestWriteAWSCredRoundTrip(t *testing.T) {
	exp := time.Date(2026, 12, 13, 15, 10, 0, 0, time.UTC)
	stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		_, _ = io.WriteString(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <AssumedRoleUser><Arn>arn:aws:sts::664145044548:assumed-role/gs-agent-diagnostics/hp</Arn></AssumedRoleUser>
    <Credentials>
      <AccessKeyId>ASIAEXAMPLE123456789</AccessKeyId>
      <SecretAccessKey>TempSecret1234567890</SecretAccessKey>
      <SessionToken>SessionToken1234567890</SessionToken>
      <Expiration>`+exp.Format(time.RFC3339)+`</Expiration>
    </Credentials>
  </AssumeRoleResult>
</AssumeRoleResponse>`)
	}))
	defer stsSrv.Close()

	secretPath := filepath.Join(t.TempDir(), "aws.key")
	raw, _ := awssts.MarshalSourceCreds(awssts.SourceCreds{
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: []byte("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
	})
	if err := keys.Seal("file", secretPath, raw); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		UIDs:   []uint32{uint32(os.Getuid())},
		STSURL: stsSrv.URL,
		AWS: []config.AWSProfile{{
			Name:     "agent-diagnostics",
			RoleARN:  "arn:aws:iam::664145044548:role/gs-agent-diagnostics",
			Region:   "us-east-1",
			Duration: "15m",
			Secret:   "file:" + secretPath,
		}},
	}
	creds := broker.LoadCreds(cfg)
	srv, err := broker.NewServer(broker.Options{Config: cfg, Creds: creds, HTTP: stsSrv.Client()})
	creds.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	sockDir, err := os.MkdirTemp("/tmp", "hp-cli-aws-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "hallpass.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()

	var out bytes.Buffer
	if err := writeAWSCred(sockPath, "agent-diagnostics", &out); err != nil {
		t.Fatalf("writeAWSCred: %v", err)
	}
	var got awsProcessCred
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal stdout %q: %v", out.String(), err)
	}
	if got.Version != 1 || got.AccessKeyID != "ASIAEXAMPLE123456789" ||
		got.SecretAccessKey != "TempSecret1234567890" || got.SessionToken != "SessionToken1234567890" ||
		got.Expiration != exp.Format(time.RFC3339) {
		t.Fatalf("unexpected credential_process JSON: %+v", got)
	}

	var listOut, listErr bytes.Buffer
	if err := writeAWSList(sockPath, &listOut, &listErr); err != nil {
		t.Fatalf("writeAWSList: %v", err)
	}
	if !strings.Contains(listOut.String(), "agent-diagnostics") || !strings.Contains(listOut.String(), "arn:aws:iam::664145044548:role/gs-agent-diagnostics") {
		t.Fatalf("unexpected aws list output: %q", listOut.String())
	}

	if err := writeAWSCred(sockPath, "../bad", &out); err == nil {
		t.Fatal("expected error for invalid profile")
	}
}

func TestDoctorAWSConfigCheck(t *testing.T) {
	dir := t.TempDir()
	awsCfg := filepath.Join(dir, "config")
	content := `[default]
region = us-east-1

[profile agent-diagnostics]
credential_process = /opt/hallpass/bin/hallpass aws cred agent-diagnostics
region = us-east-1

[profile other-app]
credential_process = op read op://vault/item/credentials
`
	if err := os.WriteFile(awsCfg, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", awsCfg)
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")

	var out bytes.Buffer
	d := &checkup{
		out: &out,
		cfg: &config.Config{
			AWS: []config.AWSProfile{
				{Name: "agent-diagnostics", RoleARN: "arn:aws:iam::664145044548:role/gs-agent-diagnostics", Region: "us-east-1"},
				{Name: "other-app", RoleARN: "arn:aws:iam::664145044548:role/other", Region: "us-east-1"},
				{Name: "missing-app", RoleARN: "arn:aws:iam::664145044548:role/missing", Region: "us-east-1"},
			},
		},
	}
	d.aws()
	got := out.String()
	if !strings.Contains(got, "ok    AWS profile agent-diagnostics uses hallpass") {
		t.Errorf("expected ok for agent-diagnostics, got:\n%s", got)
	}
	if !strings.Contains(got, "warn  AWS profile other-app") {
		t.Errorf("expected warn for other-app, got:\n%s", got)
	}
	if !strings.Contains(got, "warn  AWS profile missing-app") {
		t.Errorf("expected warn for missing-app, got:\n%s", got)
	}
}
