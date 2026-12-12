package audit

import (
	"context"
	"log/slog"
	"maps"
	"strings"
	"sync"
)

// Counters keeps fixed categories only. Request details stay in the root log.
type Counters struct {
	mu     sync.Mutex
	counts map[string]uint64
}

func (c *Counters) Snapshot() map[string]uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.counts)
}
func (c *Counters) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelWarn }
func (c *Counters) WithAttrs([]slog.Attr) slog.Handler           { return c }
func (c *Counters) WithGroup(string) slog.Handler                { return c }
func (c *Counters) Handle(_ context.Context, r slog.Record) error {
	if r.Message != "refused" {
		return nil
	}
	category := "other"
	r.Attrs(func(a slog.Attr) bool {
		if a.Key != "reason" {
			return true
		}
		reason := a.Value.String()
		switch {
		case reason == "push":
			category = "push"
		case strings.Contains(reason, "allowlist"):
			category = "repository"
		case strings.Contains(reason, "search"):
			category = "search"
		case strings.Contains(reason, "policy allow"):
			category = "policy"
		case strings.Contains(reason, "you wrote"):
			category = "authorship"
		}
		return false
	})
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.counts == nil {
		c.counts = make(map[string]uint64)
	}
	c.counts[category]++
	return nil
}
