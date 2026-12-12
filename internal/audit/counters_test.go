package audit

import (
	"log/slog"
	"testing"
)

func TestRefusalCounters(t *testing.T) {
	c := new(Counters)
	log := slog.New(c).With("repo", "private").WithGroup("group")
	log.Warn("allowed")
	log.Warn("refused", "reason", "search for private")
	log.Warn("refused", "reason", "private")
	m := c.Snapshot()
	if len(m) != 2 || m["search"] != 1 || m["other"] != 1 {
		t.Fatal(m)
	}
	delete(m, "other")
	if c.Snapshot()["other"] != 1 {
		t.Fatal("mutable snapshot")
	}
}
