package broker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/mbriggs/hallpass/internal/awssts"
	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/wire"
)

// awsRefreshMargin ensures every STS token handed to an AWS SDK has at least
// five minutes remaining, preventing long tofu plans from signing with an
// about-to-expire credential.
const awsRefreshMargin = 5 * time.Minute

type awsMintCall struct {
	done chan struct{}
	sess awssts.Session
	err  error
}

type awsSessionCache struct {
	mu       sync.Mutex
	closed   bool
	sessions map[string]awssts.Session
	inflight map[string]*awsMintCall
}

func newAWSSessionCache() *awsSessionCache {
	return &awsSessionCache{
		sessions: map[string]awssts.Session{},
		inflight: map[string]*awsMintCall{},
	}
}

func (c *awsSessionCache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for k, s := range c.sessions {
		s.Close()
		delete(c.sessions, k)
	}
}

func cloneAWSCreds(src map[string]awssts.SourceCreds) map[string]awssts.SourceCreds {
	if len(src) == 0 {
		return map[string]awssts.SourceCreds{}
	}
	out := make(map[string]awssts.SourceCreds, len(src))
	for k, v := range src {
		out[k] = v.Clone()
	}
	return out
}

func (s *Server) awsSource(name string) (awssts.SourceCreds, bool) {
	s.credsMu.RLock()
	defer s.credsMu.RUnlock()
	src, ok := s.creds.AWS[name]
	if !ok {
		return awssts.SourceCreds{}, false
	}
	return src.Clone(), true
}

func (s *Server) awsProblem(name string) string {
	s.credsMu.RLock()
	defer s.credsMu.RUnlock()
	return s.creds.Problems["aws:"+name]
}

func (s *Server) awsCred(profile string, log *slog.Logger) wire.Response {
	if !config.ValidAWSProfileName(profile) {
		log.Warn("refused", "op", "aws-cred", "reason", "invalid AWS profile name")
		return wire.Response{Error: fmt.Sprintf("invalid AWS profile name %q", profile)}
	}
	p, ok := s.cfg.AWSProfile(profile)
	if !ok {
		log.Warn("refused", "op", "aws-cred", "profile", profile, "reason", "unknown AWS profile")
		if in := s.cfg.Profile(); in != "" {
			return wire.Response{Error: fmt.Sprintf("the %s profile has no AWS profile named %q. To give it one, add the name to its aws list in %s", in, profile, config.Path)}
		}
		return wire.Response{Error: fmt.Sprintf("no AWS profile named %q. Add one: sudo /opt/hallpass/bin/hallpass aws add %s --role-arn ARN", profile, profile)}
	}
	if prob := s.awsProblem(profile); prob != "" {
		log.Error("AWS credential unavailable", "op", "aws-cred", "profile", profile, "reason", prob)
		return wire.Response{Error: fmt.Sprintf("AWS profile %s didn't load: %s", profile, prob)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sess, cached, err := s.mintAWS(ctx, p)
	if err != nil {
		log.Error("AWS AssumeRole failed", "op", "aws-cred", "profile", profile, "reason", err.Error())
		return wire.Response{Error: err.Error()}
	}
	defer sess.Close()
	log.Info("minted", "op", "aws-cred", "profile", profile, "session", sess.RoleSessionName, "cached", cached)
	return wire.Response{
		AWSCred: &wire.AWSCred{
			AccessKeyID:     sess.AccessKeyID,
			SecretAccessKey: string(sess.SecretAccessKey),
			SessionToken:    string(sess.SessionToken),
			Expiration:      sess.Expiration,
			RoleSessionName: sess.RoleSessionName,
		},
	}
}

// awsStatus lists the AWS profiles. With check, it tries each through asks,
// which the caller waits for.
func (s *Server) awsStatus(ctx context.Context, check bool, asks *sync.WaitGroup) []wire.AWSProfileStatus {
	profiles := s.cfg.AWSProfiles()
	if len(profiles) == 0 {
		return nil
	}
	out := make([]wire.AWSProfileStatus, len(profiles))
	for i, p := range profiles {
		dur, err := p.EffectiveDuration()
		durStr := p.Duration
		if err == nil {
			durStr = dur.String()
		}
		st := &out[i]
		*st = wire.AWSProfileStatus{
			Name:     p.Name,
			RoleARN:  p.RoleARN,
			Region:   p.Region,
			Duration: durStr,
			Problem:  s.awsProblem(p.Name),
		}
		if check && st.Problem == "" {
			asks.Go(func() {
				sess, err := s.assumeRoleNow(ctx, p)
				if err != nil {
					st.CheckError = err.Error()
					return
				}
				st.AssumedARN = sess.AssumedRoleARN
				sess.Close()
			})
		}
	}
	return out
}

func (s *Server) mintAWS(ctx context.Context, p config.AWSProfile) (awssts.Session, bool, error) {
	now := s.now().UTC()
	if sess, ok := s.cachedAWSSession(p.Name, now); ok {
		return sess, true, nil
	}

	s.awsCache.mu.Lock()
	if s.awsCache.closed {
		s.awsCache.mu.Unlock()
		return awssts.Session{}, false, errors.New("broker is shutting down")
	}
	if cached, ok := s.awsCache.sessions[p.Name]; ok && cached.Expiration.After(now.Add(awsRefreshMargin)) {
		cp := cached.Clone()
		s.awsCache.mu.Unlock()
		return cp, true, nil
	}
	if call, ok := s.awsCache.inflight[p.Name]; ok {
		s.awsCache.mu.Unlock()
		select {
		case <-call.done:
		case <-ctx.Done():
			return awssts.Session{}, false, ctx.Err()
		}
		if call.err != nil {
			return awssts.Session{}, false, call.err
		}
		return call.sess.Clone(), true, nil
	}
	call := &awsMintCall{done: make(chan struct{})}
	s.awsCache.inflight[p.Name] = call
	s.awsCache.mu.Unlock()

	sess, err := s.assumeRoleNow(ctx, p)

	s.awsCache.mu.Lock()
	delete(s.awsCache.inflight, p.Name)
	if err == nil {
		if s.awsCache.closed {
			sess.Close()
			call.err = errors.New("broker is shutting down")
			close(call.done)
			s.awsCache.mu.Unlock()
			return awssts.Session{}, false, call.err
		}
		if prev, ok := s.awsCache.sessions[p.Name]; ok {
			prev.Close()
		}
		s.awsCache.sessions[p.Name] = sess.Clone()
		call.sess = sess.Clone()
	} else {
		call.err = err
	}
	close(call.done)
	s.awsCache.mu.Unlock()

	if err != nil {
		return awssts.Session{}, false, err
	}
	return sess, false, nil
}

func (s *Server) cachedAWSSession(name string, now time.Time) (awssts.Session, bool) {
	s.awsCache.mu.Lock()
	defer s.awsCache.mu.Unlock()
	if s.awsCache.closed {
		return awssts.Session{}, false
	}
	cached, ok := s.awsCache.sessions[name]
	if !ok || !cached.Expiration.After(now.Add(awsRefreshMargin)) {
		return awssts.Session{}, false
	}
	return cached.Clone(), true
}

func (s *Server) assumeRoleNow(ctx context.Context, p config.AWSProfile) (awssts.Session, error) {
	src, ok := s.awsSource(p.Name)
	if !ok {
		return awssts.Session{}, fmt.Errorf("AWS profile %s has no loaded source key", p.Name)
	}
	defer src.Close()
	dur, err := p.EffectiveDuration()
	if err != nil {
		return awssts.Session{}, err
	}
	sessName, err := newRoleSessionName()
	if err != nil {
		return awssts.Session{}, err
	}
	return awssts.AssumeRole(ctx, s.http, awssts.AssumeRoleInput{
		Endpoint:        s.cfg.STSURL(),
		Region:          p.Region,
		RoleARN:         p.RoleARN,
		RoleSessionName: sessName,
		DurationSeconds: int(dur.Seconds()),
		Source:          src,
		Now:             s.now().UTC(),
	})
}

func newRoleSessionName() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "hallpass-" + hex.EncodeToString(b[:]), nil
}
