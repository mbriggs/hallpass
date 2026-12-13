// Package audit reads the broker's JSONL log: one JSON object per line written
// by slog's JSONHandler for each request the broker allows or refuses. It
// parses them, filters them, and renders them for a terminal. Where the lines
// come from, the journal or a file, is the caller's business.
//
// Clients choose much of what the log holds: the process chain, repo names,
// routes, and the text of many refusals. JSONHandler escapes control
// characters, so the log itself is safe to print, but parsing undoes the
// escaping. Everything this package renders goes through clean first.
package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Record is one JSONL line of the broker log.
type Record struct {
	Time  time.Time
	Level string
	Msg   string
	// Attrs are the line's other key/value pairs, in the order logged.
	Attrs []Attr
}

// Attr is one attribute from a JSONL log line. Value is the human-readable
// form (unquoted for strings); Raw is the JSON token bytes as logged.
type Attr struct{ Key, Value, Raw string }

// attr finds the first attribute named key.
func (r Record) attr(key string) (Attr, bool) {
	for _, a := range r.Attrs {
		if a.Key == key {
			return a, true
		}
	}
	return Attr{}, false
}

// Get returns the value of the first attr named key, or "".
func (r Record) Get(key string) string {
	a, ok := r.attr(key)
	if !ok {
		return ""
	}
	return a.Value
}

// Strings returns the JSON string array stored in key, or nil if absent or not
// a string array.
func (r Record) Strings(key string) []string {
	a, ok := r.attr(key)
	if !ok || a.Raw == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(a.Raw), &out); err != nil {
		return nil
	}
	return out
}

// Repos lists the repos the request names: the repo attr, split on its
// commas, and after a rename, the name GitHub has now.
func (r Record) Repos() []string {
	var out []string
	if repo := r.Get("repo"); repo != "" {
		out = strings.Split(repo, ",")
	}
	if now := r.Get("now"); now != "" {
		out = append(out, now)
	}
	return out
}

// Refused reports whether the broker refused the request.
func (r Record) Refused() bool { return r.Msg == "refused" }

// Refusal is one reason a request was refused. A push refusal has one per
// refused ref, since each ref can fail for its own reason.
type Refusal struct {
	Ref    string `json:"ref"`
	Reason string `json:"reason"`
}

// Refusals splits a refused record into its reasons. It returns nil for a
// record that isn't a refusal.
func (r Record) Refusals() []Refusal {
	if !r.Refused() {
		return nil
	}
	reason := r.Get("reason")
	if reason == "push" {
		if a, ok := r.attr("refs"); ok && a.Raw != "" {
			var list []Refusal
			if json.Unmarshal([]byte(a.Raw), &list) == nil && len(list) > 0 {
				return list
			}
		}
	}
	return []Refusal{{Reason: reason}}
}

// Rejected reads the refs GitHub rejected in a push the broker forwarded:
// the rejected JSON array written by the SSH gate, and rejected_more, how
// many past those it left out. ok is false when rejected is present but isn't
// a JSON array of Refusal objects.
func (r Record) Rejected() (refs []Refusal, more int, ok bool) {
	a, found := r.attr("rejected")
	if !found || a.Raw == "" || a.Raw == "null" {
		return nil, 0, true
	}
	if a.Raw[0] != '[' {
		return nil, 0, false
	}
	if err := json.Unmarshal([]byte(a.Raw), &refs); err != nil {
		return nil, 0, false
	}
	more, _ = strconv.Atoi(r.Get("rejected_more"))
	return refs, max(more, 0), true
}

// Parse reads one JSONL line slog's JSONHandler wrote. It reports false for a
// line that isn't one, such as systemd's own lines in the journal or a panic's
// stack trace.
func Parse(line string) (Record, bool) {
	s := strings.TrimSpace(line)
	if !strings.HasPrefix(s, "{") {
		return Record{}, false
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return Record{}, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return Record{}, false
	}
	var r Record
	var haveTime, haveMsg bool
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return Record{}, false
		}
		key, ok := kTok.(string)
		if !ok {
			return Record{}, false
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return Record{}, false
		}
		rawStr := strings.TrimSpace(string(raw))
		switch {
		case key == "time" && !haveTime:
			var ts string
			if json.Unmarshal(raw, &ts) != nil {
				return Record{}, false
			}
			t, err := time.Parse(time.RFC3339Nano, ts)
			if err != nil {
				return Record{}, false
			}
			r.Time, haveTime = t, true
		case key == "level" && r.Level == "":
			var lvl string
			if json.Unmarshal(raw, &lvl) != nil || lvl == "" {
				return Record{}, false
			}
			r.Level = lvl
		case key == "msg" && !haveMsg:
			var msg string
			if json.Unmarshal(raw, &msg) != nil {
				return Record{}, false
			}
			r.Msg, haveMsg = msg, true
		default:
			val := rawStr
			var str string
			if json.Unmarshal(raw, &str) == nil {
				val = str
			}
			r.Attrs = append(r.Attrs, Attr{Key: key, Value: val, Raw: rawStr})
		}
	}
	tok, err = dec.Token()
	if err != nil {
		return Record{}, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '}' {
		return Record{}, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Record{}, false
	}
	if !haveTime || !haveMsg || r.Level == "" {
		return Record{}, false
	}
	return r, true
}

// Filter picks records. The zero Filter picks every record.
type Filter struct {
	// Refused keeps only refusals.
	Refused bool
	// Repo keeps only requests for this OWNER/NAME, matched without regard
	// to case against the name the client asked for and, after a rename,
	// the current one. A GraphQL request that touches several repos logs
	// them all, joined by commas, and matches any of them.
	Repo string
	// Since keeps only records at or after it, when set.
	Since time.Time
}

// Match reports whether f picks r.
func (f Filter) Match(r Record) bool {
	if f.Refused && !r.Refused() {
		return false
	}
	if f.Repo != "" && !slices.ContainsFunc(r.Repos(), func(repo string) bool { return strings.EqualFold(repo, f.Repo) }) {
		return false
	}
	return f.Since.IsZero() || !r.Time.Before(f.Since)
}

// maxLine is the longest line Scan reads. The broker's lines are a few
// hundred bytes; anything far longer isn't one of its records.
const maxLine = 1 << 20

// ScanStats reports what Scan saw in the input stream.
type ScanStats struct {
	Lines  int
	Legacy int // skipped pre-v2 logfmt lines (starting with "time=")
}

// Scan calls fn for each record in r that f picks, in order. It returns counts
// of lines read and legacy logfmt lines skipped so callers can report mixed or
// empty logs clearly.
func Scan(r io.Reader, f Filter, fn func(Record)) (stats ScanStats, err error) {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := readLine(br)
		if errors.Is(err, io.EOF) {
			return stats, nil
		}
		if err != nil {
			return stats, err
		}
		stats.Lines++
		if rec, ok := Parse(line); ok {
			if f.Match(rec) {
				fn(rec)
			}
		} else if strings.HasPrefix(strings.TrimSpace(line), "time=") {
			stats.Legacy++
		}
	}
}

// readLine returns the next line, or "" for one longer than maxLine, whose
// rest it skips.
func readLine(br *bufio.Reader) (string, error) {
	var b []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(b) <= maxLine {
			b = append(b, chunk...)
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(b) > 0:
			err = nil
		}
		if len(b) > maxLine {
			b = nil
		}
		return string(b), err
	}
}

// ParseSince reads a --since value: a duration back from now such as 90m,
// 2h, or 3d, a date such as 2026-11-01 (midnight, local time), a date and
// time such as "2026-11-01 14:00", or an RFC 3339 time.
func ParseSince(s string, now time.Time) (time.Time, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		if n, err := strconv.Atoi(days); err == nil && n >= 0 {
			return now.AddDate(0, 0, -n), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil && d >= 0 {
		return now.Add(-d), nil
	}
	for _, layout := range []string{"2006-01-02", "2006-01-02 15:04", "2006-01-02 15:04:05"} {
		if t, err := time.ParseInLocation(layout, s, now.Location()); err == nil {
			return t, nil
		}
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Time{}, errors.New("--since takes a duration like 2h or 3d, a date like 2026-11-01, or a time like \"2026-11-01 14:00\"")
}
