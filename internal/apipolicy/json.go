package apipolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

func errorf(format string, args ...any) error {
	return fmt.Errorf(format, args...)
}

// cleanTarget rejects request targets with encodings or segments that could
// make the broker and GitHub read different paths.
func cleanTarget(t string) error {
	if !strings.HasPrefix(t, "/") {
		return errorf("request target must be a path")
	}
	path, _, _ := strings.Cut(t, "?")
	for _, c := range t {
		if c < 0x21 || c > 0x7e || c == '\\' || c == ';' || c == '#' {
			return errorf("request target has a character hallpass doesn't accept")
		}
	}
	if strings.Contains(path, "%") || strings.Contains(path, "//") {
		return errorf("request target has an encoding hallpass doesn't accept")
	}
	for _, seg := range strings.Split(path, "/")[1:] {
		if seg == "." || seg == ".." {
			return errorf("request target has a dot segment")
		}
	}
	return nil
}

// decodeStrictObject decodes one JSON object in a single pass, accepting only
// keys in allowed, refusing repeated keys and trailing data, and preserving
// numbers as json.Number.
func decodeStrictObject(body []byte, allowed []string) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	t, err := dec.Token()
	if err != nil || t != json.Delim('{') {
		return nil, errorf("request body must be one JSON object")
	}
	out := map[string]any{}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil, errorf("malformed JSON")
		}
		ks, _ := k.(string)
		if !slices.Contains(allowed, ks) {
			return nil, errorf("hallpass doesn't accept %q in this request", ks)
		}
		if _, dup := out[ks]; dup {
			return nil, errorf("request repeats %q", ks)
		}
		var val any
		if err := dec.Decode(&val); err != nil {
			return nil, errorf("malformed JSON")
		}
		out[ks] = val
	}
	if _, err := dec.Token(); err != nil {
		return nil, errorf("malformed JSON")
	}
	if dec.More() {
		return nil, errorf("request has data after its JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errorf("request has data after its JSON object")
	}
	return out, nil
}

// normalizeNumbers turns json.Number into int64 or float64, which gqlparser's
// variable coercion expects.
func normalizeNumbers(v map[string]any) map[string]any {
	var conv func(any) any
	conv = func(x any) any {
		switch t := x.(type) {
		case json.Number:
			if i, err := t.Int64(); err == nil {
				return i
			}
			f, _ := t.Float64()
			return f
		case map[string]any:
			for k, e := range t {
				t[k] = conv(e)
			}
		case []any:
			for i, e := range t {
				t[i] = conv(e)
			}
		}
		return x
	}
	if v == nil {
		return map[string]any{}
	}
	conv(v)
	return v
}
