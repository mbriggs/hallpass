package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"unicode/utf8"
)

// MaxAttr is the most bytes one attr's JSON value may take in a log line,
// quotes and escapes included.
//
// A client decides how long some values are: a refusal's reason quotes the
// path and query it sent, and its process chain and refs are its own. The
// log's readers take a record to be one line. journald splits a line longer
// than 48K into two entries, and hallpass log reads them as two lines, so a
// long enough value would end its record early and start another with text
// the client chose. Scan also skips a line past 1 MiB, which would drop the
// record. A line holds under twenty attrs, so at this bound it stays under
// 48K whatever they hold.
const MaxAttr = 2048

// markRoom is kept free for the note a cut value ends with.
const markRoom = 40

// BoundAttr is the broker logger's ReplaceAttr. It cuts a value that would
// take more than MaxAttr bytes in the JSONL line and says how much it left
// out. Numbers, times, and short structured values pass as they are.
func BoundAttr(_ []string, a slog.Attr) slog.Attr {
	switch a.Value.Kind() {
	case slog.KindString:
		s := a.Value.String()
		if jsonStringBytes(s) <= MaxAttr {
			return a
		}
		return slog.String(a.Key, cutJSONString(s))
	case slog.KindAny:
		v := a.Value.Any()
		// Mirror slog.JSONHandler: non-Marshaler errors serialize via Error(),
		// whereas json.Marshal often returns "{}" for unexported error structs.
		if _, jm := v.(json.Marshaler); !jm {
			if errVal, ok := v.(error); ok {
				s := errVal.Error()
				if jsonStringBytes(s) <= MaxAttr {
					return a
				}
				return slog.String(a.Key, cutJSONString(s))
			}
		}
		b, err := marshalJSONNoHTML(v)
		if err == nil {
			if len(b) <= MaxAttr {
				return a
			}
			if trimmed, ok := boundJSONArray(b); ok {
				return slog.Any(a.Key, trimmed)
			}
			return slog.String(a.Key, cutJSONString(string(b)))
		}
		s := fmt.Sprintf("%+v", v)
		if jsonStringBytes(s) <= MaxAttr {
			return a
		}
		return slog.String(a.Key, cutJSONString(s))
	default:
		return a
	}
}

// marshalJSONNoHTML encodes v without HTML-escaping <, >, or &, matching
// slog.JSONHandler's serialization rules.
func marshalJSONNoHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// jsonStringBytes returns an upper bound on the bytes slog's JSONHandler writes
// for s, quotes included.
func jsonStringBytes(s string) int {
	n := 2 // surrounding quotes
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		n += jsonRuneBytes(r, size)
		i += size
	}
	return n
}

func jsonRuneBytes(r rune, size int) int {
	if r == utf8.RuneError && size == 1 {
		return 3 // invalid UTF-8 becomes U+FFFD
	}
	switch r {
	case '"', '\\', '\n', '\r', '\t':
		return 2
	case '\u2028', '\u2029':
		return 6
	default:
		if r < 0x20 {
			return 6 // \u00XX
		}
		return size
	}
}

func cutJSONString(s string) string {
	n, room := 0, MaxAttr-2-markRoom
	for n < len(s) {
		r, size := utf8.DecodeRuneInString(s[n:])
		cost := jsonRuneBytes(r, size)
		if cost > room {
			break
		}
		room -= cost
		n += size
	}
	return s[:n] + fmt.Sprintf("...(%d more bytes)", len(s)-n)
}

// boundJSONArray trims a marshaled JSON array to as many leading whole elements
// as fit in MaxAttr bytes, preserving array structure for structured log readers.
func boundJSONArray(b []byte) (json.RawMessage, bool) {
	if len(b) == 0 || b[0] != '[' {
		return nil, false
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(b, &elems); err != nil {
		return nil, false
	}
	var out bytes.Buffer
	out.WriteByte('[')
	kept := 0
	for _, el := range elems {
		extra := len(el)
		if kept > 0 {
			extra++
		}
		if out.Len()+extra+1 > MaxAttr {
			break
		}
		if kept > 0 {
			out.WriteByte(',')
		}
		out.Write(el)
		kept++
	}
	if kept == 0 {
		return nil, false
	}
	out.WriteByte(']')
	return json.RawMessage(out.Bytes()), true
}
