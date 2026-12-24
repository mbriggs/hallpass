package broker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/mbriggs/hallpass/internal/github"
)

const (
	// checkFresh is how long a status check answers later ones.
	checkFresh = 10 * time.Second
	// checkBudget bounds one check. checkWait, how long a client waits for
	// it, is longer, so a check that ran out of time still says which
	// credential held it up. Both are under the 30 seconds hallpass status
	// gives the broker.
	checkBudget = 23 * time.Second
	checkWait   = 25 * time.Second
	// maxCheckWaits bounds the clients waiting on a check, so they can't
	// take the places that signing needs.
	maxCheckWaits = 8
)

// checker runs one check at a time and shares its answer. A check asks
// GitHub and AWS, outside the reserve the gh proxy keeps of the account's
// rate limit, so a loop of them must not add up.
type checker[T any] struct {
	mu   sync.Mutex
	last *checkRun[T]
	// waits holds a place for each client waiting.
	waits chan struct{}
}

// checkRun is one check. answer and at are set before done closes, and
// neither changes after.
type checkRun[T any] struct {
	done   chan struct{}
	answer T
	at     time.Time
}

// get answers from the last check while it's fresh, or the one running, or
// starts another. Clients that leave don't stop a check that others wait on.
func (c *checker[T]) get(now func() time.Time, wait time.Duration, check func(context.Context) T) (T, error) {
	var none T
	select {
	case c.waits <- struct{}{}:
		defer func() { <-c.waits }()
	default:
		return none, errors.New("the broker is already answering many status checks; try again")
	}
	c.mu.Lock()
	run := c.last
	if run != nil {
		select {
		case <-run.done:
			if now().Sub(run.at) >= checkFresh {
				run = nil
			}
		default:
		}
	}
	if run == nil {
		run = &checkRun[T]{done: make(chan struct{})}
		c.last = run
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), checkBudget)
			defer cancel()
			run.answer = check(ctx)
			run.at = now()
			close(run.done)
		}()
	}
	c.mu.Unlock()
	select {
	case <-run.done:
		return run.answer, nil
	case <-time.After(wait):
		return none, errors.New("GitHub or AWS is taking too long to answer the check; try again")
	}
}

// Account shares what GitHub says about the token and the SSH key. Every
// profile uses the same ones, so their checks must not add up either.
type Account struct {
	checks checker[accountHealth]
}

// NewAccount returns an Account for the servers of one broker.
func NewAccount() *Account {
	return &Account{checks: checker[accountHealth]{waits: make(chan struct{}, 2*maxCheckWaits)}}
}

// accountHealth is what a check of the credentials found. The errors are for
// status to show, and empty when GitHub took the credential.
type accountHealth struct {
	tokenErr    string
	login, addr string
	sshErr      string
}

// checkAccount asks GitHub whether it takes the token and the SSH key, unless
// another profile's check just did.
func (s *Server) checkAccount() accountHealth {
	h, err := s.account.checks.get(s.now, checkWait, func(ctx context.Context) accountHealth {
		var h accountHealth
		var asks sync.WaitGroup
		if tok := s.token(); tok != "" {
			asks.Go(func() {
				info, err := github.CheckToken(ctx, s.http, s.cfg.API(), tok)
				switch {
				case err != nil:
					h.tokenErr = err.Error()
				case !slices.Equal(info.Scopes, []string{"repo"}):
					h.tokenErr = fmt.Sprintf("the token's scopes are %v; hallpass needs exactly [repo]", info.Scopes)
				}
			})
		}
		if s.sshCheck != nil {
			asks.Go(func() {
				var err error
				if h.login, h.addr, err = s.checkSSH(ctx); err != nil {
					h.sshErr = err.Error()
				}
			})
		}
		asks.Wait()
		return h
	})
	if err != nil {
		return accountHealth{tokenErr: err.Error(), sshErr: err.Error()}
	}
	return h
}

// checkSSH asks GitHub about the SSH key, and stops waiting when ctx ends. The
// probe goes on after that until its own dial and idle limits end it.
func (s *Server) checkSSH(ctx context.Context) (login, addr string, err error) {
	type answer struct {
		login, addr string
		err         error
	}
	got := make(chan answer, 1)
	go func() {
		login, addr, err := s.sshCheck()
		got <- answer{login, addr, err}
	}()
	select {
	case a := <-got:
		return a.login, a.addr, a.err
	case <-ctx.Done():
		return "", "", errors.New("GitHub took too long to answer over SSH")
	}
}
