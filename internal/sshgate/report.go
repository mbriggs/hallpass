package sshgate

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"maps"
	"slices"
	"unicode/utf8"

	"github.com/mbriggs/hallpass/internal/audit"
	"github.com/mbriggs/hallpass/internal/gitpolicy"
)

// Bounds on what one push's log line says about the refs a push names,
// refuses, accepts, or rejects. Each JSON array also stays within
// audit.MaxAttr bytes so audit.BoundAttr never has to coerce it to a string.
const (
	maxRejected   = 20
	maxRejectRef  = 256
	maxRejectWhy  = 300
	truncatedMark = "..."
)

// fitJSONArray keeps up to maxItems leading entries from items whose marshaled
// JSON array fits within maxBytes, returning the kept prefix and omitted count.
func fitJSONArray[T any](items []T, maxItems, maxBytes int) ([]T, int) {
	kept := make([]T, 0, min(len(items), maxItems))
	size := 2 // []
	limit := min(len(items), maxItems)
	for i := range limit {
		b, err := json.Marshal(items[i])
		if err != nil {
			continue
		}
		extra := len(b)
		if len(kept) > 0 {
			extra++ // comma
		}
		if size+extra > maxBytes {
			break
		}
		size += extra
		kept = append(kept, items[i])
	}
	return kept, len(items) - len(kept)
}

// refusalAttrs formats a map of refused refs into bounded JSONL audit attrs
// ("refs" plus "refs_more" when entries are omitted).
func refusalAttrs(refused map[string]string) []any {
	list := make([]gitpolicy.Rejection, 0, len(refused))
	for _, ref := range slices.Sorted(maps.Keys(refused)) {
		list = append(list, gitpolicy.Rejection{
			Ref:    truncate(ref, maxRejectRef),
			Reason: truncate(refused[ref], maxRejectWhy),
		})
	}
	shown, more := fitJSONArray(list, maxRejected, audit.MaxAttr)
	attrs := []any{"refs", shown}
	if more > 0 {
		attrs = append(attrs, "refs_more", more)
	}
	return attrs
}

// logReport logs GitHub's answer to a push the broker forwarded as structured
// JSONL fields:
//
//	{"level":"INFO","msg":"pushed","refs":["refs/heads/a"]}
//	{"level":"WARN","msg":"pushed","refs":["refs/heads/a"],"rejected":[{"ref":"refs/heads/b","reason":"non-fast-forward"}]}
//	{"level":"WARN","msg":"rejected","refs":[],"rejected":[...],"rejected_more":3}
//
// A push GitHub rejected in part is still pushed; one it rejected whole is
// rejected. Neither is a hallpass refusal, so neither is msg="refused", which
// log --refused and --summary count.
func logReport(log *slog.Logger, rep gitpolicy.Report) {
	accepted := make([]string, len(rep.Accepted))
	for i, ref := range rep.Accepted {
		accepted[i] = truncate(ref, maxRejectRef)
	}
	shownAcc, accMore := fitJSONArray(accepted, len(accepted), audit.MaxAttr)
	attrs := []any{"refs", shownAcc}
	if accMore > 0 {
		attrs = append(attrs, "refs_more", accMore)
	}
	if len(rep.Rejected) == 0 {
		log.Info("pushed", attrs...)
		return
	}
	list := make([]gitpolicy.Rejection, len(rep.Rejected))
	for i, r := range rep.Rejected {
		list[i] = gitpolicy.Rejection{Ref: truncate(r.Ref, maxRejectRef), Reason: truncate(r.Reason, maxRejectWhy)}
	}
	shownRej, rejMore := fitJSONArray(list, maxRejected, audit.MaxAttr)
	attrs = append(attrs, "rejected", shownRej)
	if rejMore > 0 {
		attrs = append(attrs, "rejected_more", rejMore)
	}
	msg := "pushed"
	if len(rep.Accepted) == 0 {
		msg = "rejected"
	}
	log.Warn(msg, attrs...)
}

// sent is what the forwarded line says of a push: each command as
// REF:OLD..NEW, fitted within audit.MaxAttr and maxRejected, with sent_more
// for the rest. A ref here passed CheckPush, so it holds no space or colon.
//
//	{"level":"INFO","msg":"forwarded","sent":["refs/heads/a:0000...0000..1111...1111"]}
func sent(p gitpolicy.Push) []any {
	list := make([]string, len(p.Updates))
	for i, u := range p.Updates {
		list[i] = truncate(u.Ref, maxRejectRef) + ":" + u.Old.String() + ".." + u.New.String()
	}
	shown, more := fitJSONArray(list, maxRejected, audit.MaxAttr)
	attrs := []any{"sent", shown}
	if more > 0 {
		attrs = append(attrs, "sent_more", more)
	}
	return attrs
}

// truncate cuts s to at most n bytes on a rune boundary, marking the cut.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - len(truncatedMark)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + truncatedMark
}

// reportCapture captures GitHub's receive-pack report up to max bytes. When
// sideBand is true, side-band 2 progress packets are discarded so noisy hook
// output cannot starve side-band 1 status lines out of the buffer.
type reportCapture struct {
	sideBand bool
	max      int
	buf      bytes.Buffer
	hdr      [4]byte
	hdrLen   int
	inPkt    bool
	rem      int
	band     byte
	raw      bool
}

func (c *reportCapture) writeCapped(p []byte) {
	if room := c.max - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(len(p), room)])
	}
}

func (c *reportCapture) Write(p []byte) (int, error) {
	orig := len(p)
	if !c.sideBand || c.raw {
		c.writeCapped(p)
		return orig, nil
	}
	for len(p) > 0 {
		if !c.inPkt {
			n := copy(c.hdr[c.hdrLen:], p)
			c.hdrLen += n
			p = p[n:]
			if c.hdrLen < 4 {
				break
			}
			pktLen, err := parsePktLen(c.hdr)
			if err != nil || (pktLen != 0 && pktLen < 5) {
				c.raw = true
				c.writeCapped(c.hdr[:])
				c.writeCapped(p)
				break
			}
			c.hdrLen = 0
			if pktLen == 0 {
				c.writeCapped(c.hdr[:])
				continue
			}
			c.inPkt = true
			c.rem = pktLen - 4
			c.band = 0
			continue
		}
		if c.band == 0 {
			c.band = p[0]
			p = p[1:]
			c.rem--
			if c.band != 2 {
				c.writeCapped(c.hdr[:])
				c.writeCapped([]byte{c.band})
			}
			if c.rem == 0 {
				c.inPkt = false
			}
			continue
		}
		take := min(len(p), c.rem)
		if c.band != 2 {
			c.writeCapped(p[:take])
		}
		p = p[take:]
		c.rem -= take
		if c.rem == 0 {
			c.inPkt = false
		}
	}
	return orig, nil
}

func (c *reportCapture) Bytes() []byte { return c.buf.Bytes() }
