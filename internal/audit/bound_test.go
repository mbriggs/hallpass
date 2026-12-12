package audit

import (
	"bytes"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"testing"
)

// journald splits a line past this many bytes into two entries.
const journalLineMax = 48 << 10

func boundedLine(t *testing.T, attrs ...any) string {
	t.Helper()
	var out bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{ReplaceAttr: BoundAttr}))
	log.With("via", "gh", "uid", 501).Warn("refused", attrs...)
	if strings.Count(out.String(), "\n") != 1 {
		t.Fatalf("logged %d lines", strings.Count(out.String(), "\n"))
	}
	return out.String()
}

// A record stays one line the log's readers take whole, whatever a client
// puts in the values it controls.
func TestBoundAttrKeepsALineShort(t *testing.T) {
	// Each of these is the costliest kind of text to quote.
	hostile := []string{
		strings.Repeat("x y", 40000),
		strings.Repeat("\x00", 100000),
		strings.Repeat("\xff", 100000),
		strings.Repeat("\u2028", 50000),
		strings.Repeat(`"\`, 50000),
		strings.Repeat("é ", 50000),
		// A second record, for a reader that took the line in two.
		strings.Repeat("a", 49000) + `{"level":"INFO","msg":"pushed","via":"ssh","uid":0,"repo":"acme/widgets","refs":["refs/heads/main"]}`,
	}
	var attrs []any
	for i := range 18 {
		attrs = append(attrs, "k"+strconv.Itoa(i), hostile[i%len(hostile)])
	}
	line := boundedLine(t, attrs...)
	if len(line) > journalLineMax {
		t.Fatalf("the line is %d bytes, past journald's %d", len(line), journalLineMax)
	}
	rec, ok := Parse(strings.TrimSuffix(line, "\n"))
	if !ok || rec.Msg != "refused" || rec.Get("via") != "gh" {
		t.Fatalf("the line doesn't parse as the record logged: %v %+v", ok, rec)
	}
	for i := range 18 {
		v := rec.Get("k" + strconv.Itoa(i))
		wantSrc := replaceInvalidUTF8(hostile[i%len(hostile)])
		prefix := v[:strings.LastIndex(v, "...(")]
		if !strings.HasPrefix(wantSrc, prefix) || !strings.HasSuffix(v, " more bytes)") {
			t.Errorf("k%d isn't a marked prefix of its value: %.60q...", i, v)
		}
	}
}

func TestBoundAttr(t *testing.T) {
	// Values under the bound, and kinds that are always short, are logged
	// as they were.
	refs := []Refusal{{Ref: "refs/heads/a", Reason: "agents can't push tags"}}
	line := boundedLine(t, "reason", "a short reason", "refs", refs, "sent", []string{"a", "b"}, "status", 404, "ok", true)
	for _, want := range []string{
		`"reason":"a short reason"`,
		`"refs":[{"ref":"refs/heads/a","reason":"agents can't push tags"}]`,
		`"sent":["a","b"]`,
		`"status":404`,
		`"ok":true`,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("no %s in %s", want, line)
		}
	}
	// A value just under the bound is whole, and one over it is cut on a
	// rune boundary and says how much is gone.
	whole := strings.Repeat("a", MaxAttr-2)
	if line := boundedLine(t, "k", whole); !strings.Contains(line, `"k":"`+whole+`"`) {
		t.Errorf("a value of %d bytes was cut", len(whole))
	}
	long := strings.Repeat("é", MaxAttr)
	rec, _ := Parse(strings.TrimSuffix(boundedLine(t, "k", long), "\n"))
	v := rec.Get("k")
	kept, note, _ := strings.Cut(v, "...(")
	if kept == "" || strings.Trim(kept, "é") != "" {
		t.Errorf("cut inside a rune: %q", v[max(0, len(kept)-8):])
	}
	if want := strconv.Itoa(len(long)-len(kept)) + " more bytes)"; note != want {
		t.Errorf("note %q, want %q", note, want)
	}
	// A slice past the bound keeps as many whole elements as fit in MaxAttr,
	// preserving JSON array structure so Record.Strings / Record.Refusals work.
	var manyRefs []string
	for i := range 200 {
		manyRefs = append(manyRefs, "refs/heads/agent/branch-"+strconv.Itoa(i))
	}
	arrLine := boundedLine(t, "refs", manyRefs)
	if len(arrLine) > MaxAttr+200 {
		t.Errorf("a long slice wasn't cut: %d bytes", len(arrLine))
	}
	arrRec, ok := Parse(strings.TrimSuffix(arrLine, "\n"))
	if !ok {
		t.Fatalf("bounded slice line didn't parse: %s", arrLine)
	}
	if got := arrRec.Strings("refs"); len(got) == 0 || got[0] != "refs/heads/agent/branch-0" {
		t.Errorf("bounded slice lost JSON array structure: got %v from %s", got, arrLine)
	}
	// A map past the bound is cut as bounded text.
	many := map[string]string{}
	for i := range 500 {
		many["refs/heads/agent/"+strconv.Itoa(i)] = "agents can only update branches they created"
	}
	if line := boundedLine(t, "refs", many); len(line) > MaxAttr+200 || !strings.Contains(line, "more bytes)") {
		t.Errorf("a long map wasn't cut: %d bytes", len(line))
	}
	// An error value past the bound is measured by Error(), not json.Marshal("{}").
	hugeErr := errors.New(strings.Repeat("boom ", 20000))
	errLine := boundedLine(t, "err", hugeErr)
	if len(errLine) > MaxAttr+200 || !strings.Contains(errLine, "more bytes)") {
		t.Errorf("a long error wasn't cut: %d bytes", len(errLine))
	}
}
