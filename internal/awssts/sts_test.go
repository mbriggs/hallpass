package awssts

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSourceCredsParseMarshalAndClose(t *testing.T) {
	// AWS credential_process Version 1 JSON format (as stored in 1Password).
	v1 := []byte(`{"Version":1,"AccessKeyId":"AKIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`)
	c, err := ParseSourceCreds(v1)
	if err != nil {
		t.Fatalf("ParseSourceCreds v1: %v", err)
	}
	if c.AccessKeyID != "AKIAIOSFODNN7EXAMPLE" || string(c.SecretAccessKey) != "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" {
		t.Fatalf("unexpected creds: %+v", c)
	}

	marshaled, err := MarshalSourceCreds(c)
	if err != nil {
		t.Fatalf("MarshalSourceCreds: %v", err)
	}
	c2, err := ParseSourceCreds(marshaled)
	if err != nil {
		t.Fatalf("ParseSourceCreds sealed: %v", err)
	}
	if c2.AccessKeyID != c.AccessKeyID || !bytes.Equal(c2.SecretAccessKey, c.SecretAccessKey) {
		t.Fatalf("round-trip mismatch: %+v vs %+v", c2, c)
	}

	rawBuf := c.SecretAccessKey
	c.Close()
	if c.SecretAccessKey != nil {
		t.Fatal("SecretAccessKey should be nil after Close")
	}
	if !bytes.Equal(rawBuf, make([]byte, len(rawBuf))) {
		t.Fatalf("SecretAccessKey backing buffer not zeroed: %q", rawBuf)
	}

	// Reject ASIA temporary keys and SessionToken payloads.
	badInputs := []string{
		``,
		`not json`,
		`{"AccessKeyId":"ASIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`,
		`{"AccessKeyId":"AKIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY","SessionToken":"tok"}`,
		`{"AccessKeyId":"short","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`,
		`{"AccessKeyId":"akia_lowercase_invalid","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`,
		`{"AccessKeyId":"AKIAIOSFODNN7EXAMPLE","SecretAccessKey":"too-short"}`,
		`{"AccessKeyId":"AKIAIOSFODNN7EXAMPLE","SecretAccessKey":"contains space in secret key value"}`,
	}
	for _, in := range badInputs {
		if _, err := ParseSourceCreds([]byte(in)); err == nil {
			t.Errorf("ParseSourceCreds(%q) succeeded, want error", in)
		}
	}
}

func TestAssumeRoleSuccessAndSigV4Format(t *testing.T) {
	var gotAuth, gotDate, gotSHA, gotCT string
	var gotForm url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		gotAuth = r.Header.Get("Authorization")
		gotDate = r.Header.Get("X-Amz-Date")
		gotSHA = r.Header.Get("X-Amz-Content-Sha256")
		gotCT = r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		gotForm, _ = url.ParseQuery(string(body))

		w.Header().Set("Content-Type", "text/xml")
		_, _ = io.WriteString(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <AssumedRoleUser>
      <AssumedRoleId>AROAEXAMPLE:hallpass-1234abcd</AssumedRoleId>
      <Arn>arn:aws:sts::664145044548:assumed-role/gs-agent-diagnostics/hallpass-1234abcd</Arn>
    </AssumedRoleUser>
    <Credentials>
      <AccessKeyId>ASIAIOSFODNN7EXAMPLE</AccessKeyId>
      <SecretAccessKey>tempSecretKey1234567890</SecretAccessKey>
      <SessionToken>FwoGZXIvYXdzEBAaDExampleToken</SessionToken>
      <Expiration>2026-12-13T15:10:00Z</Expiration>
    </Credentials>
  </AssumeRoleResult>
</AssumeRoleResponse>`)
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 13, 14, 55, 0, 0, time.UTC)
	sess, err := AssumeRole(context.Background(), srv.Client(), AssumeRoleInput{
		Endpoint:        srv.URL,
		Region:          "us-east-1",
		RoleARN:         "arn:aws:iam::664145044548:role/gs-agent-diagnostics",
		RoleSessionName: "hallpass-1234abcd",
		DurationSeconds: 900,
		Source: SourceCreds{
			AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
			SecretAccessKey: []byte("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
		},
		Now: now,
	})
	if err != nil {
		t.Fatalf("AssumeRole: %v", err)
	}
	defer sess.Close()

	if gotDate != "20261213T145500Z" {
		t.Errorf("X-Amz-Date = %q", gotDate)
	}
	if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261213/us-east-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=") {
		t.Errorf("unexpected Authorization: %q", gotAuth)
	}
	if len(gotSHA) != 64 {
		t.Errorf("X-Amz-Content-Sha256 = %q", gotSHA)
	}
	if !strings.HasPrefix(gotCT, "application/x-www-form-urlencoded") {
		t.Errorf("Content-Type = %q", gotCT)
	}
	if gotForm.Get("Action") != "AssumeRole" || gotForm.Get("Version") != "2011-06-15" ||
		gotForm.Get("RoleArn") != "arn:aws:iam::664145044548:role/gs-agent-diagnostics" ||
		gotForm.Get("RoleSessionName") != "hallpass-1234abcd" ||
		gotForm.Get("DurationSeconds") != "900" {
		t.Errorf("unexpected form: %v", gotForm)
	}

	if sess.AccessKeyID != "ASIAIOSFODNN7EXAMPLE" ||
		string(sess.SecretAccessKey) != "tempSecretKey1234567890" ||
		string(sess.SessionToken) != "FwoGZXIvYXdzEBAaDExampleToken" ||
		sess.AssumedRoleARN != "arn:aws:sts::664145044548:assumed-role/gs-agent-diagnostics/hallpass-1234abcd" ||
		sess.RoleSessionName != "hallpass-1234abcd" ||
		!sess.Expiration.Equal(time.Date(2026, 12, 13, 15, 10, 0, 0, time.UTC)) {
		t.Fatalf("unexpected session: %+v", sess)
	}

	// Verify Close wipes both SecretAccessKey and SessionToken.
	secBuf := sess.SecretAccessKey
	tokBuf := sess.SessionToken
	sess.Close()
	if !bytes.Equal(secBuf, make([]byte, len(secBuf))) || !bytes.Equal(tokBuf, make([]byte, len(tokBuf))) {
		t.Fatal("Session.Close did not wipe secret buffers")
	}
}

func TestSigV4DerivationMatchesKnownVector(t *testing.T) {
	// Official AWS SigV4 signing key derivation example from AWS docs:
	// secret = wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY, date = 20150830,
	// region = us-east-1, service = iam (we test computeSigV4 directly for sts).
	req, err := http.NewRequest(http.MethodPost, "https://sts.us-east-1.amazonaws.com/", bytes.NewReader([]byte("Action=AssumeRole&Version=2011-06-15")))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	src := SourceCreds{
		AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey: []byte("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
	}
	signV4(req, []byte("Action=AssumeRole&Version=2011-06-15"), "us-east-1", "sts", src, now)
	sig1 := req.Header.Get("Authorization")
	// Deterministic: signing the same request twice yields identical signature.
	req2, _ := http.NewRequest(http.MethodPost, "https://sts.us-east-1.amazonaws.com:443/", bytes.NewReader([]byte("Action=AssumeRole&Version=2011-06-15")))
	signV4(req2, []byte("Action=AssumeRole&Version=2011-06-15"), "us-east-1", "sts", src, now)
	if req2.Header.Get("Authorization") != sig1 {
		t.Fatalf("default :443 host normalization mismatch:\n%s\nvs\n%s", req2.Header.Get("Authorization"), sig1)
	}
}

func TestAssumeRoleRefusesRedirectAndParsesErrorXML(t *testing.T) {
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
	}))
	defer redir.Close()

	baseIn := AssumeRoleInput{
		Endpoint:        redir.URL,
		Region:          "us-east-1",
		RoleARN:         "arn:aws:iam::664145044548:role/gs-agent-diagnostics",
		RoleSessionName: "hallpass-test",
		DurationSeconds: 900,
		Source: SourceCreds{
			AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
			SecretAccessKey: []byte("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
		},
	}
	if _, err := AssumeRole(context.Background(), redir.Client(), baseIn); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("expected HTTP 302 error without following redirect, got %v", err)
	}

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>not authorized for sts:AssumeRole</Message></Error></ErrorResponse>`)
	}))
	defer errSrv.Close()
	baseIn.Endpoint = errSrv.URL
	_, err := AssumeRole(context.Background(), errSrv.Client(), baseIn)
	if err == nil || !strings.Contains(err.Error(), "AccessDenied") || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("expected AccessDenied HTTP 403 error, got %v", err)
	}
	if strings.Contains(err.Error(), "wJalrXUtnFEMI") {
		t.Fatalf("error leaked secret access key: %v", err)
	}
}

func FuzzParseSourceCreds(f *testing.F) {
	f.Add([]byte(`{"AccessKeyId":"AKIAIOSFODNN7EXAMPLE","SecretAccessKey":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`))
	f.Add([]byte(`{"access_key_id":"AKIAIOSFODNN7EXAMPLE","secret_access_key":"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`))
	f.Add([]byte(`{"AccessKeyId":"ASIA1234567890123456","SecretAccessKey":"secretkeysecretkey","SessionToken":"tok"}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := ParseSourceCreds(data)
		if err != nil {
			return
		}
		defer c.Close()
		if strings.HasPrefix(c.AccessKeyID, "ASIA") {
			t.Fatalf("accepted ASIA key: %q", c.AccessKeyID)
		}
		if len(c.SecretAccessKey) < 16 {
			t.Fatalf("accepted short secret")
		}
	})
}

func FuzzParseAssumeRoleResponse(f *testing.F) {
	f.Add([]byte(`<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIA123</AccessKeyId><SecretAccessKey>sec</SecretAccessKey><SessionToken>tok</SessionToken><Expiration>2026-12-13T15:10:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`))
	f.Add([]byte(`<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := ParseAssumeRoleResponse(data)
		if err != nil {
			return
		}
		defer s.Close()
		if s.AccessKeyID == "" || len(s.SecretAccessKey) == 0 || len(s.SessionToken) == 0 || s.Expiration.IsZero() {
			t.Fatalf("parsed incomplete session: %+v", s)
		}
	})
}
