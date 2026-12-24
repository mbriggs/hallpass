package broker

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/mbriggs/hallpass/internal/wire"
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

// checker runs one status check at a time and shares its answer. A check asks
// GitHub and AWS, outside the reserve the gh proxy keeps of the account's
// rate limit, so a loop of them must not add up.
type checker struct {
	mu   sync.Mutex
	last *checkRun
	// waits holds a place for each client waiting.
	waits chan struct{}
}

// checkRun is one check. status and at are set before done closes, and
// neither changes after.
type checkRun struct {
	done   chan struct{}
	status *wire.Status
	at     time.Time
}

// get answers from the last check while it's fresh, or the one running, or
// starts another. Clients that leave don't stop a check that others wait on.
func (c *checker) get(now func() time.Time, wait time.Duration, check func(context.Context) *wire.Status) (*wire.Status, error) {
	select {
	case c.waits <- struct{}{}:
		defer func() { <-c.waits }()
	default:
		return nil, errors.New("the broker is already answering many status checks; try again")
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
		run = &checkRun{done: make(chan struct{})}
		c.last = run
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), checkBudget)
			defer cancel()
			run.status = check(ctx)
			run.at = now()
			close(run.done)
		}()
	}
	c.mu.Unlock()
	select {
	case <-run.done:
		return run.status, nil
	case <-time.After(wait):
		return nil, errors.New("GitHub or AWS is taking too long to answer the check; try again")
	}
}
