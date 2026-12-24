// Package wire defines the broker's local socket protocols: the tagged JSON
// request/response messages on the control socket and the framed byte stream
// on the SSH socket. It has no internal package dependencies so clients never
// pull in server code.
package wire

import "time"

// ProtocolVersion is the v2 control-socket wire version.
const ProtocolVersion = 2

// MaxControlRequest bounds one control-socket request. A commit to sign
// carries its whole message.
const MaxControlRequest = 4 << 20

// Request is what a client sends on the control socket.
type Request struct {
	Version int    `json:"version"`
	Op      string `json:"op"` // "status", "sign", "refusals", or "aws-cred"
	// Check asks status to confirm the credentials with GitHub and AWS.
	Check bool `json:"check,omitempty"`
	// Data is the git object to sign.
	Data []byte `json:"data,omitempty"`
	// Profile names the configured AWS profile for aws-cred.
	Profile string `json:"profile,omitempty"`
}

// Response is what the broker sends back on the control socket. Error is set
// alone on failure.
type Response struct {
	Refusals  map[string]uint64 `json:"refusals,omitempty"`
	Error     string            `json:"error,omitempty"`
	Status    *Status           `json:"status,omitempty"`
	Signature string            `json:"signature,omitempty"`
	AWSCred   *AWSCred          `json:"aws_cred,omitempty"`
}

// AWSCred is a short-lived STS session returned for AWS credential_process.
type AWSCred struct {
	AccessKeyID     string    `json:"access_key_id"`
	SecretAccessKey string    `json:"secret_access_key"`
	SessionToken    string    `json:"session_token"`
	Expiration      time.Time `json:"expiration"`
	RoleSessionName string    `json:"role_session_name,omitempty"`
}

// Status describes the running broker.
type Status struct {
	// Profile is the one whose socket answered, or "" for the top level.
	Profile string             `json:"profile,omitempty"`
	Token   *CredStatus        `json:"token,omitempty"`
	SSH     *CredStatus        `json:"ssh,omitempty"`
	Signing *CredStatus        `json:"signing,omitempty"`
	AWS     []AWSProfileStatus `json:"aws,omitempty"`
	Repos   []string           `json:"repos,omitempty"`
	// Policy lists the global changes to the default operations.
	Policy string `json:"policy,omitempty"`
	// Grants lists the temporary grants in force.
	Grants []string `json:"grants,omitempty"`
	// Checked is set when the request asked for a live check against GitHub and AWS.
	Checked bool `json:"checked,omitempty"`
	// Version is the running broker's build, and Binary the SHA-256 of
	// its executable, so a client can tell it's running an old install.
	Version string `json:"version,omitempty"`
	Binary  string `json:"binary,omitempty"`
	// Config is the revision of the config the broker runs, so a client can
	// tell when the file has changed since.
	Config string `json:"config,omitempty"`
}

// AWSProfileStatus describes one brokered AWS profile.
type AWSProfileStatus struct {
	Name       string `json:"name"`
	RoleARN    string `json:"role_arn"`
	Region     string `json:"region"`
	Duration   string `json:"duration"`
	Problem    string `json:"problem,omitempty"`
	AssumedARN string `json:"assumed_arn,omitempty"`
	CheckError string `json:"check_error,omitempty"`
}

// CredStatus describes one credential.
type CredStatus struct {
	Problem    string    `json:"problem,omitempty"`
	Login      string    `json:"login,omitempty"`
	Source     string    `json:"source,omitempty"`
	Created    time.Time `json:"created,omitzero"`
	Expires    time.Time `json:"expires,omitzero"`
	Public     string    `json:"public,omitempty"`
	Addr       string    `json:"addr,omitempty"`
	CheckError string    `json:"check_error,omitempty"`
}
