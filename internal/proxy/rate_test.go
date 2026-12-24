package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mbriggs/hallpass/internal/config"
)

// The broker refuses requests once GitHub reports fewer than rateReserve
// left in the hour, and only for the core limit, until it resets.
func TestHoldsRateReserve(t *testing.T) {
	t.Parallel()
	future, past := time.Now().Add(time.Hour), time.Unix(1, 0)
	// Each answer reports a rate limit, and want is the status of the
	// request after it.
	steps := []struct {
		resource  string
		remaining int
		reset     time.Time
		want      int
	}{
		{"search", 0, future, 200},
		{"core", rateReserve, future, 200},
		{"core", 0, past, 200},
		{"core", rateReserve - 1, future.Add(time.Second), 429},
	}
	var n atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := steps[min(int(n.Add(1))-1, len(steps)-1)]
		w.Header().Set("X-RateLimit-Resource", s.resource)
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(s.remaining))
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(s.reset.Unix(), 10))
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"full_name":"acme/widgets"}`)
	}))
	t.Cleanup(up.Close)
	client := ghClient(t, up.URL, config.Repo{Match: "acme/widgets"})
	get := func() int {
		resp, err := client.Get("http://api.github.com/repos/acme/widgets")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	get()
	for _, s := range steps {
		if got := get(); got != s.want {
			t.Errorf("after %d %s requests left: %d, want %d", s.remaining, s.resource, got, s.want)
		}
	}
}

// GitHub limits REST and GraphQL apart, so plenty of one says nothing about
// the other, and a late answer doesn't raise the count.
func TestRateLimitsAreApart(t *testing.T) {
	t.Parallel()
	s := mustServer(t, Options{Config: &config.Config{}})
	reset := time.Now().Add(time.Hour)
	note := func(res string, left int, reset time.Time) {
		h := http.Header{}
		h.Set("X-RateLimit-Resource", res)
		h.Set("X-RateLimit-Remaining", strconv.Itoa(left))
		h.Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
		s.rates.note(&http.Response{Header: h})
	}
	note(graphqlLimit, rateReserve-1, reset)
	note(coreLimit, 5000, reset)
	if !s.rates.low(graphqlLimit) || s.rates.low(coreLimit) {
		t.Errorf("graphql low %v, core low %v; want true, false", s.rates.low(graphqlLimit), s.rates.low(coreLimit))
	}
	note(graphqlLimit, rateReserve+5, reset)
	if !s.rates.low(graphqlLimit) {
		t.Error("an answer that arrived late raised the count")
	}
	note(graphqlLimit, 5000, reset.Add(-time.Hour))
	if !s.rates.low(graphqlLimit) {
		t.Error("an answer from the hour before raised the count")
	}
	note(graphqlLimit, 5000, reset.Add(time.Hour))
	if s.rates.low(graphqlLimit) {
		t.Error("a new hour didn't bring the limit back")
	}
}
