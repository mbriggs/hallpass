package proxy

import (
	"net/http"
	"strconv"
	"sync"
	"time"
)

// rateReserve is how many API requests an hour hallpass leaves for the user's
// own use of the token's account.
const rateReserve = 1000

// GitHub counts REST and GraphQL requests against separate hourly limits.
const (
	coreLimit    = "core"
	graphqlLimit = "graphql"
)

// rate is what GitHub last said is left of one hourly limit.
type rate struct {
	remaining int
	reset     time.Time
}

// Rates is what's left of the token's limits. Servers that use one token share
// one, since GitHub counts their requests together.
type Rates struct {
	mu   sync.Mutex
	left map[string]rate
}

func (r *Rates) note(resp *http.Response) {
	// Searches have limits of their own, of 30 and 10 a minute, that say
	// nothing about the hourly ones.
	res := resp.Header.Get("X-RateLimit-Resource")
	if res == "" {
		res = coreLimit
	}
	rem, err := strconv.Atoi(resp.Header.Get("X-RateLimit-Remaining"))
	if err != nil || (res != coreLimit && res != graphqlLimit) {
		return
	}
	sec, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64)
	if err != nil {
		return
	}
	reset := time.Unix(sec, 0)
	r.mu.Lock()
	defer r.mu.Unlock()
	// Answers to concurrent requests arrive out of order. An older hour's says
	// nothing now, and within one hour the count only falls. GitHub can give
	// one hour's reset a second apart in two answers.
	if old, ok := r.left[res]; ok && (reset.Before(old.reset) || reset.Before(old.reset.Add(time.Minute)) && old.remaining < rem) {
		return
	}
	if r.left == nil {
		r.left = map[string]rate{}
	}
	r.left[res] = rate{rem, reset}
}

// low reports whether the limit res is down to the user's reserve.
func (r *Rates) low(res string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.left[res]
	return ok && time.Now().Before(l.reset) && l.remaining < rateReserve
}
