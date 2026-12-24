package broker

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/wire"
)

// Checks asked for together or one after another share one answer, until it's
// no longer fresh.
func TestStatusChecksDontAddUp(t *testing.T) {
	var asked atomic.Int32
	srv, err := NewServer(Options{
		Config:   &config.Config{SSH: &config.Key{}},
		SSHCheck: func() (string, string, error) { asked.Add(1); return "mbriggs", "github.com:22", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	var clock atomic.Int64
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	srv.now = now
	check := func() {
		st, err := srv.checks.get(now, 5*time.Second, func(ctx context.Context) *wire.Status { return srv.status(ctx, true) })
		if err != nil || st.SSH.Login != "mbriggs" {
			t.Errorf("%+v, %v", st, err)
		}
	}
	var wg sync.WaitGroup
	for range maxCheckWaits {
		wg.Go(check)
	}
	wg.Wait()
	check()
	if n := asked.Load(); n != 1 {
		t.Errorf("asked GitHub %d times, want 1", n)
	}
	clock.Add(int64(checkFresh / time.Second))
	check()
	if n := asked.Load(); n != 2 {
		t.Errorf("a later check asked GitHub %d times in all, want 2", n)
	}
}

// A slow check lets go of the clients waiting for it, turns away more than a
// few, and still answers whoever asks once it's done.
func TestSlowCheckLetsClientsGo(t *testing.T) {
	c := checker[*wire.Status]{waits: make(chan struct{}, 1)}
	finish := make(chan struct{})
	slow := func(context.Context) *wire.Status { <-finish; return &wire.Status{Version: "x"} }
	left := make(chan error, 1)
	go func() {
		_, err := c.get(time.Now, 200*time.Millisecond, slow)
		left <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if _, err := c.get(time.Now, time.Second, slow); err == nil || !strings.Contains(err.Error(), "many status checks") {
		t.Errorf("a client past the limit got %v", err)
	}
	if err := <-left; err == nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("a client that waited got %v", err)
	}
	close(finish)
	st, err := c.get(time.Now, 5*time.Second, func(context.Context) *wire.Status {
		t.Error("asked again while the first check was still good")
		return nil
	})
	if err != nil || st.Version != "x" {
		t.Errorf("%+v, %v", st, err)
	}
}
