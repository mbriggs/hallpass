package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/mbriggs/hallpass/internal/awssts"
	"github.com/mbriggs/hallpass/internal/client"
	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/keys"
	"github.com/mbriggs/hallpass/internal/system"
	"github.com/mbriggs/hallpass/internal/wire"
)

const awsUsage = `usage: hallpass aws <add|remove|list|cred> ...

  sudo /opt/hallpass/bin/hallpass aws add NAME --role-arn ARN [--region us-east-1] [--duration 15m]
  sudo /opt/hallpass/bin/hallpass aws remove NAME
  hallpass aws list
  hallpass aws cred NAME
`

func awsCmd(args []string) error {
	if len(args) == 0 {
		return errors.New(strings.TrimSpace(awsUsage))
	}
	switch args[0] {
	case "add":
		return awsAdd(args[1:])
	case "remove":
		return awsRemove(args[1:])
	case "list":
		return awsList(args[1:])
	case "cred":
		return awsCred(args[1:])
	default:
		return fmt.Errorf("unknown aws subcommand %q\n%s", args[0], strings.TrimSpace(awsUsage))
	}
}

func awsCred(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: hallpass aws cred PROFILE")
	}
	return writeAWSCred(config.Socket("hallpass"), args[0], os.Stdout)
}

type awsProcessCred struct {
	Version         int    `json:"Version"`
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken"`
	Expiration      string `json:"Expiration"`
}

func writeAWSCred(socket, profile string, out io.Writer) error {
	if !config.ValidAWSProfileName(profile) {
		return fmt.Errorf("invalid AWS profile name %q", profile)
	}
	resp, err := client.Ask(socket, wire.Request{Op: "aws-cred", Profile: profile})
	if err != nil {
		return err
	}
	if resp.AWSCred == nil {
		return errors.New("broker returned no AWS credentials")
	}
	c := resp.AWSCred
	//nolint:gosec // AWS credential_process v1 stdout format requires SessionToken.
	return json.NewEncoder(out).Encode(awsProcessCred{
		Version:         1,
		AccessKeyID:     c.AccessKeyID,
		SecretAccessKey: c.SecretAccessKey,
		SessionToken:    c.SessionToken,
		Expiration:      c.Expiration.UTC().Format(time.RFC3339),
	})
}

func awsList(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: hallpass aws list")
	}
	return writeAWSList(config.Socket("hallpass"), os.Stdout, os.Stderr)
}

func writeAWSList(socket string, out, errOut io.Writer) error {
	resp, err := client.Ask(socket, wire.Request{Op: "status"})
	if err != nil {
		return err
	}
	if resp.Status != nil && len(resp.Status.AWS) == 0 && resp.Status.Profile != "" {
		fmt.Fprintf(errOut, "The %s profile has no AWS profiles. Name some in its aws list in %s.\n", resp.Status.Profile, config.Path)
		return nil
	}
	if resp.Status == nil || len(resp.Status.AWS) == 0 {
		fmt.Fprintf(errOut, "No AWS profiles configured. Add one: sudo %s aws add NAME --role-arn ARN\n", system.Binary)
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	for _, p := range resp.Status.AWS {
		if p.Problem != "" {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\tBROKEN: %s\n", p.Name, p.Region, p.Duration, p.RoleARN, p.Problem)
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.Name, p.Region, p.Duration, p.RoleARN)
	}
	return tw.Flush()
}

func awsAdd(args []string) error {
	fs := flag.NewFlagSet("aws add", flag.ExitOnError)
	roleARN := fs.String("role-arn", "", "IAM role ARN to assume")
	region := fs.String("region", "us-east-1", "AWS STS region")
	duration := fs.String("duration", config.DefaultAWSDuration.String(), "STS session duration (15m to 1h)")
	fs.Parse(reorder(args, "--role-arn", "--region", "--duration", "-role-arn", "-region", "-duration"))
	if fs.NArg() != 1 || *roleARN == "" {
		return errors.New("usage: sudo hallpass aws add NAME --role-arn ARN [--region us-east-1] [--duration 15m]")
	}
	if err := system.RequireRoot("aws add"); err != nil {
		return err
	}
	name := fs.Arg(0)
	candidate := config.AWSProfile{
		Name:     name,
		RoleARN:  strings.TrimSpace(*roleARN),
		Region:   strings.TrimSpace(*region),
		Duration: strings.TrimSpace(*duration),
		Secret:   "file:/placeholder",
	}
	if err := candidate.Validate(); err != nil {
		return err
	}
	src, err := readAWSSourceCreds(os.Stdin, os.Stderr)
	if err != nil {
		return err
	}
	defer src.Close()
	// After the prompt, since another command may change the config during it.
	cfg, err := config.Load(config.Path)
	if err != nil {
		return err
	}

	return storeAWSProfile(cfg, candidate, src)
}

func readAWSSourceCreds(in *os.File, promptOut io.Writer) (awssts.SourceCreds, error) {
	if term.IsTerminal(int(in.Fd())) {
		fmt.Fprint(promptOut, "IAM user access key ID (AKIA...): ")
		line, err := bufio.NewReader(in).ReadString('\n')
		if err != nil && line == "" {
			return awssts.SourceCreds{}, errors.New("no access key ID entered")
		}
		id := strings.TrimSpace(line)
		fmt.Fprint(promptOut, "IAM user secret access key (won't echo): ")
		sec, err := term.ReadPassword(int(in.Fd()))
		fmt.Fprintln(promptOut)
		if err != nil {
			return awssts.SourceCreds{}, err
		}
		defer clear(sec)
		return awssts.NewSourceCreds(id, sec)
	}
	raw, err := io.ReadAll(io.LimitReader(in, 64<<10))
	if err != nil {
		return awssts.SourceCreds{}, err
	}
	defer clear(raw)
	return parseAWSSourceInput(raw)
}

// parseAWSSourceInput accepts either AWS credential_process JSON (such as
// `op read` output) or two lines: ACCESS_KEY_ID followed by SECRET_ACCESS_KEY.
func parseAWSSourceInput(raw []byte) (awssts.SourceCreds, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return awssts.SourceCreds{}, errors.New("no AWS credentials on stdin (pass credential_process JSON or two lines: ACCESS_KEY_ID and SECRET_ACCESS_KEY)")
	}
	if trimmed[0] == '{' {
		return awssts.ParseSourceCreds(trimmed)
	}
	lines := strings.Split(strings.ReplaceAll(string(trimmed), "\r\n", "\n"), "\n")
	if len(lines) < 2 {
		return awssts.SourceCreds{}, errors.New("expected credential_process JSON or two lines on stdin: ACCESS_KEY_ID and SECRET_ACCESS_KEY")
	}
	return awssts.NewSourceCreds(lines[0], []byte(lines[1]))
}

func storeAWSProfile(cfg *config.Config, profile config.AWSProfile, src awssts.SourceCreds) error {
	dur, err := profile.EffectiveDuration()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sess, err := awssts.AssumeRole(ctx, httpClient, awssts.AssumeRoleInput{
		Endpoint:        cfg.STSURL,
		Region:          profile.Region,
		RoleARN:         profile.RoleARN,
		RoleSessionName: "hallpass-setup-check",
		DurationSeconds: int(dur.Seconds()),
		Source:          src,
	})
	if err != nil {
		return err
	}
	assumedARN := sess.AssumedRoleARN
	sess.Close()

	payload, err := awssts.MarshalSourceCreds(src)
	if err != nil {
		return err
	}
	defer clear(payload)

	backend := keys.DefaultBackend()
	path, err := newStatePath("aws-"+profile.Name, backend)
	if err != nil {
		return err
	}
	if err := keys.Seal(backend, path, payload); err != nil {
		return err
	}
	if err := ownByService(path); err != nil {
		_ = os.Remove(path)
		return err
	}

	profile.Secret = backend + ":" + path
	var oldSecret string
	replaced := false
	for i := range cfg.AWS {
		if cfg.AWS[i].Name == profile.Name {
			oldSecret = cfg.AWS[i].Secret
			cfg.AWS[i] = profile
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.AWS = append(cfg.AWS, profile)
	}
	if err := commit(cfg); err != nil {
		removeIfUnused(path, err)
		return err
	}
	if oldSecret != "" {
		removeStored(oldSecret)
	}
	fmt.Fprintf(os.Stderr, "Stored AWS profile %s (%s), %s.\n",
		profile.Name, assumedARN, storedWhere(backend, path, "sealed to this machine's TPM"))
	fmt.Fprintf(os.Stderr, "Wire ~/.aws/config to use it:\n\n  [profile %s]\n  credential_process = %s aws cred %s\n  region = %s\n",
		profile.Name, system.Binary, profile.Name, profile.Region)
	return nil
}

func awsRemove(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: sudo hallpass aws remove NAME")
	}
	if err := system.RequireRoot("aws remove"); err != nil {
		return err
	}
	cfg, err := config.Load(config.Path)
	if err != nil {
		return err
	}
	old, err := cfg.RemoveAWSProfile(args[0])
	if err != nil {
		return err
	}
	if err := commit(cfg); err != nil {
		return err
	}
	removeStored(old.Secret)
	fmt.Fprintf(os.Stderr, "Removed AWS profile %s. Rotate or delete the IAM user access key in AWS too.\n", old.Name)
	return nil
}
