// Package awssts exchanges a sealed IAM user access key for short-lived AWS
// STS AssumeRole sessions using Signature Version 4.
//
// It uses only the Go standard library and depends on no other internal
// packages. Callers are responsible for closing SourceCreds and Session values
// so secret bytes are wiped from memory when no longer needed.
package awssts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// MinDurationSeconds is the minimum STS AssumeRole duration AWS accepts.
	MinDurationSeconds = 900
	// MaxDurationSeconds bounds broker-minted STS sessions to one hour.
	MaxDurationSeconds = 3600

	stsVersion      = "2011-06-15"
	maxResponseSize = 1 << 20
)

// SourceCreds holds a long-lived IAM user access key pair used only to call
// sts:AssumeRole. SecretAccessKey is kept as a byte slice so Close can wipe it.
type SourceCreds struct {
	AccessKeyID     string
	SecretAccessKey []byte
}

// Clone returns an independent copy whose SecretAccessKey has its own backing
// array.
func (c *SourceCreds) Clone() SourceCreds {
	return SourceCreds{
		AccessKeyID:     c.AccessKeyID,
		SecretAccessKey: bytes.Clone(c.SecretAccessKey),
	}
}

// Close wipes SecretAccessKey in memory.
func (c *SourceCreds) Close() {
	clear(c.SecretAccessKey)
	c.SecretAccessKey = nil
}

// Session is a temporary STS session returned by AssumeRole.
type Session struct {
	AccessKeyID     string
	SecretAccessKey []byte
	SessionToken    []byte
	Expiration      time.Time
	AssumedRoleARN  string
	RoleSessionName string
}

// Clone returns an independent copy of s.
func (s *Session) Clone() Session {
	return Session{
		AccessKeyID:     s.AccessKeyID,
		SecretAccessKey: bytes.Clone(s.SecretAccessKey),
		SessionToken:    bytes.Clone(s.SessionToken),
		Expiration:      s.Expiration,
		AssumedRoleARN:  s.AssumedRoleARN,
		RoleSessionName: s.RoleSessionName,
	}
}

// Close wipes the session's secret bytes in memory.
func (s *Session) Close() {
	clear(s.SecretAccessKey)
	clear(s.SessionToken)
	s.SecretAccessKey = nil
	s.SessionToken = nil
}

// AssumeRoleInput configures one STS AssumeRole call.
type AssumeRoleInput struct {
	// Endpoint overrides the regional STS endpoint when set (used in tests).
	Endpoint        string
	Region          string
	RoleARN         string
	RoleSessionName string
	DurationSeconds int
	Source          SourceCreds
	// Now overrides the signing timestamp when non-zero (used in tests).
	Now time.Time
}

// EndpointForRegion returns the regional AWS STS HTTPS endpoint.
func EndpointForRegion(region string) string {
	return "https://sts." + region + ".amazonaws.com"
}

type sealedCredsJSON struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
}

// ParseSourceCreds parses a sealed source credential payload or AWS
// credential_process JSON (Version 1) into validated SourceCreds.
func ParseSourceCreds(raw []byte) (SourceCreds, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return SourceCreds{}, errors.New("empty AWS credentials")
	}
	var payload struct {
		AccessKeyIDLower     string `json:"access_key_id"`
		SecretAccessKeyLower string `json:"secret_access_key"`
		AccessKeyIDAWS       string `json:"AccessKeyId"`
		SecretAccessKeyAWS   string `json:"SecretAccessKey"`
		SessionTokenAWS      string `json:"SessionToken"`
		SessionTokenLower    string `json:"session_token"`
	}
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return SourceCreds{}, fmt.Errorf("parsing AWS credentials JSON: %w", err)
	}
	if payload.SessionTokenAWS != "" || payload.SessionTokenLower != "" {
		return SourceCreds{}, errors.New("temporary session credentials cannot be stored as an AWS source key; provide the IAM user access key")
	}
	id := payload.AccessKeyIDLower
	if id == "" {
		id = payload.AccessKeyIDAWS
	}
	secret := payload.SecretAccessKeyLower
	if secret == "" {
		secret = payload.SecretAccessKeyAWS
	}
	return NewSourceCreds(id, []byte(secret))
}

// NewSourceCreds validates and constructs SourceCreds from an access key ID
// and secret access key.
func NewSourceCreds(accessKeyID string, secretAccessKey []byte) (SourceCreds, error) {
	id := strings.TrimSpace(accessKeyID)
	sec := bytes.TrimSpace(secretAccessKey)
	if err := ValidateAccessKeyID(id); err != nil {
		return SourceCreds{}, err
	}
	if len(sec) < 16 || len(sec) > 256 || bytes.ContainsAny(sec, " \t\r\n") {
		return SourceCreds{}, errors.New("invalid AWS secret access key")
	}
	return SourceCreds{
		AccessKeyID:     id,
		SecretAccessKey: bytes.Clone(sec),
	}, nil
}

// ValidateAccessKeyID checks that id looks like an IAM user access key ID.
func ValidateAccessKeyID(id string) error {
	if len(id) < 16 || len(id) > 128 {
		return errors.New("AWS access key ID must be between 16 and 128 characters")
	}
	if strings.HasPrefix(id, "ASIA") {
		return errors.New("ASIA keys are temporary session tokens; provide a long-lived IAM user access key (AKIA...)")
	}
	for i := range len(id) {
		c := id[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !ok {
			return errors.New("AWS access key ID must contain only uppercase letters and digits")
		}
	}
	return nil
}

// MarshalSourceCreds encodes c into canonical JSON for sealing.
func MarshalSourceCreds(c SourceCreds) ([]byte, error) {
	if _, err := NewSourceCreds(c.AccessKeyID, c.SecretAccessKey); err != nil {
		return nil, err
	}
	return json.Marshal(sealedCredsJSON{
		AccessKeyID:     c.AccessKeyID,
		SecretAccessKey: string(c.SecretAccessKey),
	})
}

// AssumeRole calls AWS STS AssumeRole with SigV4 authentication and returns
// the temporary credentials.
func AssumeRole(ctx context.Context, client *http.Client, in AssumeRoleInput) (Session, error) {
	if in.Region == "" {
		return Session{}, errors.New("awssts: region is required")
	}
	if in.RoleARN == "" {
		return Session{}, errors.New("awssts: role ARN is required")
	}
	if in.RoleSessionName == "" {
		return Session{}, errors.New("awssts: role session name is required")
	}
	if in.DurationSeconds < MinDurationSeconds || in.DurationSeconds > MaxDurationSeconds {
		return Session{}, fmt.Errorf("awssts: duration %ds outside [%d, %d]", in.DurationSeconds, MinDurationSeconds, MaxDurationSeconds)
	}
	if _, err := NewSourceCreds(in.Source.AccessKeyID, in.Source.SecretAccessKey); err != nil {
		return Session{}, fmt.Errorf("awssts: %w", err)
	}
	endpoint := in.Endpoint
	if endpoint == "" {
		endpoint = EndpointForRegion(in.Region)
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return Session{}, fmt.Errorf("awssts: invalid endpoint %q", endpoint)
	}

	form := url.Values{
		"Action":          {"AssumeRole"},
		"DurationSeconds": {strconv.Itoa(in.DurationSeconds)},
		"RoleArn":         {in.RoleARN},
		"RoleSessionName": {in.RoleSessionName},
		"Version":         {stsVersion},
	}
	body := []byte(form.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return Session{}, err
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	signV4(req, body, in.Region, "sts", in.Source, now.UTC())

	hc := noRedirectClient(client)
	resp, err := hc.Do(req)
	if err != nil {
		return Session{}, fmt.Errorf("calling AWS STS: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return Session{}, fmt.Errorf("reading AWS STS response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return Session{}, parseSTSError(resp.StatusCode, respBody)
	}
	sess, err := ParseAssumeRoleResponse(respBody)
	if err != nil {
		return Session{}, err
	}
	sess.RoleSessionName = in.RoleSessionName
	return sess, nil
}

func noRedirectClient(base *http.Client) *http.Client {
	if base == nil {
		return &http.Client{
			Timeout: 20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	cp := *base
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

func signV4(req *http.Request, body []byte, region, service string, creds SourceCreds, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256Hex(body)
	contentType := "application/x-www-form-urlencoded; charset=utf-8"
	host := canonicalHost(req.URL)

	req.Host = host
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("X-Amz-Date", amzDate)

	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := canonicalQueryString(req.URL.Query())
	signedHeaders := "content-type;host;x-amz-content-sha256;x-amz-date"
	canonicalHeaders := "content-type:" + contentType + "\n" +
		"host:" + host + "\n" +
		"x-amz-content-sha256:" + payloadHash + "\n" +
		"x-amz-date:" + amzDate + "\n"

	canonicalReq := req.Method + "\n" +
		canonicalURI + "\n" +
		canonicalQuery + "\n" +
		canonicalHeaders + "\n" +
		signedHeaders + "\n" +
		payloadHash

	scope := dateStamp + "/" + region + "/" + service + "/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" +
		amzDate + "\n" +
		scope + "\n" +
		sha256Hex([]byte(canonicalReq))

	sig := computeSigV4(creds.SecretAccessKey, dateStamp, region, service, stringToSign)
	req.Header.Set("Authorization",
		"AWS4-HMAC-SHA256 Credential="+creds.AccessKeyID+"/"+scope+
			", SignedHeaders="+signedHeaders+
			", Signature="+sig)
}

func computeSigV4(secret []byte, dateStamp, region, service, stringToSign string) string {
	prefixed := make([]byte, 4+len(secret))
	copy(prefixed, "AWS4")
	copy(prefixed[4:], secret)
	kDate := hmacSHA256(prefixed, dateStamp)
	clear(prefixed)
	kRegion := hmacSHA256(kDate, region)
	clear(kDate)
	kService := hmacSHA256(kRegion, service)
	clear(kRegion)
	kSigning := hmacSHA256(kService, "aws4_request")
	clear(kService)
	sig := hmacSHA256(kSigning, stringToSign)
	clear(kSigning)
	return hex.EncodeToString(sig)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func canonicalHost(u *url.URL) string {
	host := u.Host
	switch u.Scheme {
	case "https":
		host = strings.TrimSuffix(host, ":443")
	case "http":
		host = strings.TrimSuffix(host, ":80")
	}
	return host
}

func canonicalQueryString(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	// url.Values.Encode sorts keys; replace '+' with '%20' for SigV4.
	return strings.ReplaceAll(q.Encode(), "+", "%20")
}

// ParseAssumeRoleResponse parses an AWS STS AssumeRole XML response into a
// validated Session.
func ParseAssumeRoleResponse(body []byte) (Session, error) {
	var parsed struct {
		Result struct {
			AssumedRoleUser struct {
				Arn string `xml:"Arn"`
			} `xml:"AssumedRoleUser"`
			Credentials struct {
				AccessKeyID     string `xml:"AccessKeyId"`
				SecretAccessKey string `xml:"SecretAccessKey"`
				SessionToken    string `xml:"SessionToken"`
				Expiration      string `xml:"Expiration"`
			} `xml:"Credentials"`
		} `xml:"AssumeRoleResult"`
	}
	if err := xml.Unmarshal(body, &parsed); err != nil {
		return Session{}, fmt.Errorf("parsing AWS STS AssumeRole XML: %w", err)
	}
	c := parsed.Result.Credentials
	if c.AccessKeyID == "" || c.SecretAccessKey == "" || c.SessionToken == "" || c.Expiration == "" {
		return Session{}, errors.New("AWS STS AssumeRole response missing required credential fields")
	}
	exp, err := time.Parse(time.RFC3339, c.Expiration)
	if err != nil {
		return Session{}, fmt.Errorf("parsing AWS STS Expiration %q: %w", c.Expiration, err)
	}
	return Session{
		AccessKeyID:     c.AccessKeyID,
		SecretAccessKey: []byte(c.SecretAccessKey),
		SessionToken:    []byte(c.SessionToken),
		Expiration:      exp.UTC(),
		AssumedRoleARN:  parsed.Result.AssumedRoleUser.Arn,
	}, nil
}

func parseSTSError(statusCode int, body []byte) error {
	var parsed struct {
		Error struct {
			Code    string `xml:"Code"`
			Message string `xml:"Message"`
		} `xml:"Error"`
	}
	if err := xml.Unmarshal(body, &parsed); err == nil && (parsed.Error.Code != "" || parsed.Error.Message != "") {
		msg := strings.TrimSpace(parsed.Error.Message)
		if len(msg) > 240 {
			msg = msg[:240] + "..."
		}
		if parsed.Error.Code != "" && msg != "" {
			return fmt.Errorf("AWS STS AssumeRole failed (HTTP %d, %s): %s", statusCode, parsed.Error.Code, msg)
		}
		if parsed.Error.Code != "" {
			return fmt.Errorf("AWS STS AssumeRole failed (HTTP %d, %s)", statusCode, parsed.Error.Code)
		}
		return fmt.Errorf("AWS STS AssumeRole failed (HTTP %d): %s", statusCode, msg)
	}
	return fmt.Errorf("AWS STS AssumeRole failed (HTTP %d)", statusCode)
}
