package sshgate

import (
	"bytes"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mbriggs/hallpass/internal/audit"
	"github.com/mbriggs/hallpass/internal/gitpolicy"
)

// logged runs logReport through the production BoundAttr handler and parses
// the line the way hallpass log does.
func logged(t *testing.T, rep gitpolicy.Report) audit.Record {
	t.Helper()
	var buf bytes.Buffer
	h := slog.NewJSONHandler(&buf, &slog.HandlerOptions{ReplaceAttr: audit.BoundAttr})
	logReport(slog.New(h).With("via", "ssh", "repo", "acme/widgets", "op", "receive-pack"), rep)
	if strings.Count(buf.String(), "\n") != 1 {
		t.Fatalf("logReport wrote %q, want one line", buf.String())
	}
	r, ok := audit.Parse(buf.String())
	if !ok {
		t.Fatalf("hallpass log can't parse %q", buf.String())
	}
	return r
}

func TestLogReport(t *testing.T) {
	// GitHub's reason is text from the network: spaces, colons, quotes,
	// brackets, JSON of its own, control characters, and invalid UTF-8.
	hostile := `pre-receive hook declined: "x" map[refs/heads/a:b] [{"ref":"forged"}] ` + "\x1b[31m\r\n\xff"
	for _, tc := range []struct {
		name         string
		rep          gitpolicy.Report
		level, msg   string
		refs         []string
		rejected     []audit.Refusal
		rejectedMore int
	}{
		{"accepted", gitpolicy.Report{Accepted: []string{"refs/heads/a", "refs/heads/b"}}, "INFO", "pushed", []string{"refs/heads/a", "refs/heads/b"}, nil, 0},
		{"none either way", gitpolicy.Report{}, "INFO", "pushed", []string{}, nil, 0},
		{"partly rejected",
			gitpolicy.Report{Accepted: []string{"refs/heads/a"}, Rejected: []gitpolicy.Rejection{{Ref: "refs/heads/b", Reason: hostile}}},
			"WARN", "pushed", []string{"refs/heads/a"}, []audit.Refusal{{Ref: "refs/heads/b", Reason: strings.ToValidUTF8(hostile, "\ufffd")}}, 0},
		{"wholly rejected",
			gitpolicy.Report{Rejected: []gitpolicy.Rejection{{Ref: "refs/heads/b", Reason: "non-fast-forward"}, {Ref: "refs/heads/c"}}},
			"WARN", "rejected", []string{}, []audit.Refusal{{Ref: "refs/heads/b", Reason: "non-fast-forward"}, {Ref: "refs/heads/c"}}, 0},
	} {
		r := logged(t, tc.rep)
		if r.Level != tc.level || r.Msg != tc.msg || fmt.Sprint(r.Strings("refs")) != fmt.Sprint(tc.refs) {
			t.Errorf("%s: level=%s msg=%s refs=%v, want %s %s %v", tc.name, r.Level, r.Msg, r.Strings("refs"), tc.level, tc.msg, tc.refs)
		}
		got, more, ok := r.Rejected()
		if !ok || more != tc.rejectedMore || fmt.Sprint(got) != fmt.Sprint(tc.rejected) {
			t.Errorf("%s: rejected %q, %d more, ok %v; want %q", tc.name, got, more, ok, tc.rejected)
		}
		if r.Refused() {
			t.Errorf("%s: GitHub's rejection reads as a hallpass refusal", tc.name)
		}
	}
}

// One push can name many refs, and GitHub's reasons can be long, so every
// structured array stays within audit.MaxAttr even under production BoundAttr
// and still parses back cleanly for hallpass log.
func TestLogReportBounds(t *testing.T) {
	var rep gitpolicy.Report
	long := strings.Repeat("é", 1000) // two bytes each, so a cut can split one
	total := maxRejected + 5
	for i := range total {
		rep.Rejected = append(rep.Rejected, gitpolicy.Rejection{Ref: "refs/heads/" + strings.Repeat("r", 500) + strconv.Itoa(i), Reason: long})
	}
	var buf bytes.Buffer
	h := slog.NewJSONHandler(&buf, &slog.HandlerOptions{ReplaceAttr: audit.BoundAttr})
	logReport(slog.New(h).With("via", "ssh", "repo", "acme/widgets", "op", "receive-pack"), rep)
	if n := buf.Len(); n > audit.MaxAttr+512 {
		t.Errorf("line is %d bytes", n)
	}
	r, ok := audit.Parse(buf.String())
	if !ok {
		t.Fatalf("failed to parse bounded report: %s", buf.String())
	}
	got, more, ok := r.Rejected()
	if !ok || len(got) == 0 || len(got)+more != total {
		t.Fatalf("%d rejected, %d more, ok %v; want >0 entries summing to %d", len(got), more, ok, total)
	}
	for _, f := range got {
		if len(f.Ref) > maxRejectRef || len(f.Reason) > maxRejectWhy || !utf8.ValidString(f.Reason) ||
			!strings.HasSuffix(f.Reason, truncatedMark) || !strings.HasSuffix(f.Ref, truncatedMark) {
			t.Errorf("not cut to bounds: %d-byte ref, %d-byte reason %q", len(f.Ref), len(f.Reason), f.Reason[len(f.Reason)-8:])
		}
	}

	// A large accepted push (> 2 KiB of refs) must stay an array and render its
	// accepted refs + "more", never "GitHub accepted none of the refs".
	var accRep gitpolicy.Report
	for i := range 100 {
		accRep.Accepted = append(accRep.Accepted, fmt.Sprintf("refs/heads/agent/long-branch-name-%03d", i))
	}
	accRec := logged(t, accRep)
	accRefs := accRec.Strings("refs")
	if len(accRefs) == 0 || accRec.Get("refs_more") == "" {
		t.Fatalf("large accepted push lost refs or refs_more: refs=%d refs_more=%q", len(accRefs), accRec.Get("refs_more"))
	}
	rendered := audit.View{Loc: time.UTC}.Line(accRec)
	if strings.Contains(rendered, "accepted none") || !strings.Contains(rendered, "refs/heads/agent/long-branch-name-000") || !strings.Contains(rendered, "more") {
		t.Errorf("unexpected rendered push line: %s", rendered)
	}

	// A large refused push must preserve structured Refusals() under BoundAttr.
	refused := map[string]string{}
	for i := range 25 {
		refused[fmt.Sprintf("refs/heads/agent/refused-%02d", i)] = strings.Repeat("reason ", 35)
	}
	var refBuf bytes.Buffer
	refLog := slog.New(slog.NewJSONHandler(&refBuf, &slog.HandlerOptions{ReplaceAttr: audit.BoundAttr}))
	refLog.With("via", "ssh", "repo", "acme/widgets", "op", "receive-pack").Warn("refused", append([]any{"reason", "push"}, refusalAttrs(refused)...)...)
	refRec, ok := audit.Parse(refBuf.String())
	if !ok {
		t.Fatalf("failed to parse refused push line: %s", refBuf.String())
	}
	refs := refRec.Refusals()
	if len(refs) == 0 || refs[0].Ref == "" || refRec.Get("refs_more") == "" {
		t.Fatalf("large refused push lost structured refusals: %+v refs_more=%q", refs, refRec.Get("refs_more"))
	}

	// HTML characters (<, >, &) and control bytes (\x1b) must never expand a
	// single entry past audit.MaxAttr and collapse the array to [].
	for _, tc := range []struct {
		name   string
		ref    string
		reason string
	}{
		{"angle brackets", "refs/heads/" + strings.Repeat("<", 256), "agents can only update branches they created: '" + strings.Repeat("<", 256) + "'"},
		{"ansi control bytes", "refs/heads/" + strings.Repeat("\x1b", 256), strings.Repeat("\x1b[31m", 100)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			l := slog.New(slog.NewJSONHandler(&b, &slog.HandlerOptions{ReplaceAttr: audit.BoundAttr}))
			l.With("via", "ssh", "repo", "acme/widgets", "op", "receive-pack").Warn(
				"refused", append([]any{"reason", "push"}, refusalAttrs(map[string]string{tc.ref: tc.reason})...)...)
			rec, ok := audit.Parse(b.String())
			if !ok {
				t.Fatalf("failed to parse: %s", b.String())
			}
			got := rec.Refusals()
			if len(got) != 1 || got[0].Ref == "" || got[0].Reason == "push" {
				t.Fatalf("entry collapsed under escaping: %+v raw=%s", got, b.String())
			}
			repRec := logged(t, gitpolicy.Report{Rejected: []gitpolicy.Rejection{{Ref: tc.ref, Reason: tc.reason}}})
			rej, more, ok := repRec.Rejected()
			if !ok || len(rej) != 1 || more != 0 {
				t.Fatalf("rejected collapsed under escaping: rej=%+v more=%d ok=%v", rej, more, ok)
			}
		})
	}
}

func TestReportCaptureDropsSideBandProgress(t *testing.T) {
	pkt := func(band byte, payload string) []byte {
		n := len(payload) + 5
		return fmt.Appendf(nil, "%04x%c%s", n, band, payload)
	}
	var stream bytes.Buffer
	// A valid empty pkt-line (0004) before band-2 progress must not disable filtering.
	stream.WriteString("0004")
	// Write > 2 MiB of side-band 2 progress before the actual band-1 report.
	chunk := pkt(2, strings.Repeat("p", 4000)+"\n")
	for range 600 {
		stream.Write(chunk)
	}
	inner := "000eunpack ok\n001aok refs/heads/agent/x\n0000"
	stream.Write(pkt(1, inner))
	stream.WriteString("0000")

	rc := &reportCapture{sideBand: true, max: 1 << 20}
	// Feed in awkward prime-sized chunks to exercise pkt-line splitting.
	raw := stream.Bytes()
	for len(raw) > 0 {
		step := min(len(raw), 137)
		_, _ = rc.Write(raw[:step])
		raw = raw[step:]
	}
	rep := gitpolicy.ReportStatus(rc.Bytes(), true)
	if !rep.Answered || len(rep.Accepted) != 1 || rep.Accepted[0] != "refs/heads/agent/x" {
		t.Fatalf("ReportStatus after 0004 + 2 MiB of band-2 progress = %+v, want Answered=true Accepted=[refs/heads/agent/x]", rep)
	}

	// Band byte 0x00 must be recorded once, not repeat the 4-byte header per byte.
	rcZero := &reportCapture{sideBand: true, max: 1024}
	zeroPkt := []byte("0008\x00abc0000")
	_, _ = rcZero.Write(zeroPkt)
	if !bytes.Equal(rcZero.Bytes(), zeroPkt) {
		t.Errorf("band-0 packet corrupted: got %q, want %q", rcZero.Bytes(), zeroPkt)
	}

	// Oversized pkt-line (> 65520) falls back to capped raw mode cleanly.
	rcHuge := &reportCapture{sideBand: true, max: 32}
	_, _ = rcHuge.Write([]byte("fff1" + strings.Repeat("z", 64)))
	if len(rcHuge.Bytes()) != 32 {
		t.Errorf("oversized pkt-line wrote %d bytes, want capped 32", len(rcHuge.Bytes()))
	}
}
