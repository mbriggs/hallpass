package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mbriggs/hallpass/internal/gitref"
)

const (
	// DefaultAWSDuration is the default STS session lifetime (AWS minimum).
	DefaultAWSDuration = 15 * time.Minute
	// MinAWSDuration is the shortest STS session AWS accepts.
	MinAWSDuration = 15 * time.Minute
	// MaxAWSDuration caps broker-minted STS sessions to one hour.
	MaxAWSDuration = time.Hour
)

// AWSProfile configures one brokered AWS STS role profile.
type AWSProfile struct {
	Name     string `toml:"name"`
	RoleARN  string `toml:"role_arn"`
	Region   string `toml:"region"`
	Duration string `toml:"duration,omitempty"`
	// Secret names where the IAM user access key JSON is stored:
	// "tpm:/path", "sealed:/path", or "file:/path".
	Secret string `toml:"secret"`
}

// EffectiveDuration returns the profile's parsed STS duration, defaulting to
// DefaultAWSDuration when Duration is empty.
func (p AWSProfile) EffectiveDuration() (time.Duration, error) {
	if strings.TrimSpace(p.Duration) == "" {
		return DefaultAWSDuration, nil
	}
	d, err := time.ParseDuration(p.Duration)
	if err != nil {
		return 0, fmt.Errorf("duration %q: %w", p.Duration, err)
	}
	if d < MinAWSDuration || d > MaxAWSDuration {
		return 0, fmt.Errorf("duration %s must be between %s and %s", d, MinAWSDuration, MaxAWSDuration)
	}
	if d%time.Second != 0 {
		return 0, fmt.Errorf("duration %s must be a whole number of seconds", d)
	}
	return d, nil
}

// Validate checks every field of p.
func (p AWSProfile) Validate() error {
	if !ValidAWSProfileName(p.Name) {
		return fmt.Errorf("aws profile name %q: want 1-64 ASCII letters, digits, '.', '_', or '-', starting with a letter or digit", p.Name)
	}
	if !ValidAWSRoleARN(p.RoleARN) {
		return fmt.Errorf("aws profile %s: role_arn %q is not a valid IAM role ARN", p.Name, p.RoleARN)
	}
	if !ValidAWSRegion(p.Region) {
		return fmt.Errorf("aws profile %s: region %q is not a valid AWS region", p.Name, p.Region)
	}
	if _, err := p.EffectiveDuration(); err != nil {
		return fmt.Errorf("aws profile %s: %w", p.Name, err)
	}
	if _, err := gitref.ParseKeyRef(p.Secret); err != nil {
		return fmt.Errorf("aws profile %s: secret: %w", p.Name, err)
	}
	return nil
}

// ValidAWSProfileName reports whether name is a safe AWS profile identifier.
func ValidAWSProfileName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return false
		}
		if !isAlphaNum && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// ValidAWSRoleARN reports whether arn is a well-formed AWS IAM role ARN.
func ValidAWSRoleARN(arn string) bool {
	if len(arn) < 20 || len(arn) > 512 {
		return false
	}
	rest, ok := strings.CutPrefix(arn, "arn:")
	if !ok {
		return false
	}
	part, rest, ok := strings.Cut(rest, ":iam::")
	if !ok || (part != "aws" && part != "aws-cn" && part != "aws-us-gov") {
		return false
	}
	acct, rolePath, ok := strings.Cut(rest, ":role/")
	if !ok || len(acct) != 12 {
		return false
	}
	for i := range len(acct) {
		if acct[i] < '0' || acct[i] > '9' {
			return false
		}
	}
	if rolePath == "" || strings.HasPrefix(rolePath, "/") || strings.HasSuffix(rolePath, "/") {
		return false
	}
	for seg := range strings.SplitSeq(rolePath, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for i := range len(seg) {
			if !isIAMRoleChar(seg[i]) {
				return false
			}
		}
	}
	return true
}

func isIAMRoleChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '+', '=', ',', '.', '@', '_', '-':
		return true
	}
	return false
}

// ValidAWSRegion reports whether region looks like an AWS region identifier
// such as "us-east-1" or "us-gov-west-1".
func ValidAWSRegion(region string) bool {
	if len(region) < 6 || len(region) > 32 {
		return false
	}
	parts := strings.Split(region, "-")
	if len(parts) < 3 {
		return false
	}
	first := parts[0]
	if len(first) != 2 || !isAllLowerAlpha(first) {
		return false
	}
	last := parts[len(parts)-1]
	if len(last) == 0 || !isAllDigits(last) {
		return false
	}
	for _, mid := range parts[1 : len(parts)-1] {
		if len(mid) == 0 || !isAllLowerAlpha(mid) {
			return false
		}
	}
	return true
}

func isAllLowerAlpha(s string) bool {
	for i := range len(s) {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validateAWSProfiles(profiles []AWSProfile) error {
	seen := map[string]bool{}
	for _, p := range profiles {
		if err := p.Validate(); err != nil {
			return err
		}
		if seen[p.Name] {
			return fmt.Errorf("aws profile %q appears twice; keep one entry per profile", p.Name)
		}
		seen[p.Name] = true
	}
	return nil
}

// FindAWSProfile looks up an AWS profile by exact name in c.
func (c *Config) FindAWSProfile(name string) (*AWSProfile, bool) {
	if c == nil {
		return nil, false
	}
	for i := range c.AWS {
		if c.AWS[i].Name == name {
			return &c.AWS[i], true
		}
	}
	return nil, false
}

// RemoveAWSProfile removes the named AWS profile from c and returns it. It
// also takes the name out of the profiles whose agents could use it.
func (c *Config) RemoveAWSProfile(name string) (AWSProfile, error) {
	for i := range c.AWS {
		if c.AWS[i].Name == name {
			old := c.AWS[i]
			c.AWS = append(c.AWS[:i], c.AWS[i+1:]...)
			for j := range c.Profiles {
				p := &c.Profiles[j]
				p.AWS = slices.DeleteFunc(p.AWS, func(n string) bool { return n == name })
			}
			return old, nil
		}
	}
	return AWSProfile{}, errors.New("no AWS profile named " + name)
}
