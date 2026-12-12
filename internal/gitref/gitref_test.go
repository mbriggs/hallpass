package gitref

import (
	"strings"
	"testing"
)

func TestParseRepo(t *testing.T) {
	for in, want := range map[string]string{"acme/widgets": "acme/widgets", "/acme/widgets.git/": "acme/widgets"} {
		if r, err := ParseRepo(in); err != nil || r.String() != want {
			t.Errorf("ParseRepo(%q) = %v, %v", in, r, err)
		}
	}
	for _, in := range []string{"acme", "acme/../x", "../x", "a/b/c", "a/b c", "a/b.git.git"} {
		if _, err := ParseRepo(in); err == nil {
			t.Errorf("ParseRepo(%q) accepted", in)
		}
	}
}

// The SSH gate runs `<service> '<owner>/<name>.git'` on GitHub, and the
// broker matches repos against its allowlist by name. So a repo ParseRepo
// accepts can't hold a quote or a path step, and its name means the same
// repo when parsed again.
func FuzzParseRepo(f *testing.F) {
	for _, s := range []string{"acme/widgets", "/acme/widgets.git", "a.b/c-d_e", "acme/..", "acme/widgets/extra", "acme/widgets.git.git"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseRepo(s)
		if err != nil {
			return
		}
		for _, part := range []string{r.Owner, r.Name} {
			if part == "" || part == "." || part == ".." ||
				strings.Trim(part, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") != "" {
				t.Fatalf("ParseRepo(%q) = %q", s, r)
			}
		}
		if again, err := ParseRepo(r.String()); err != nil || again != r {
			t.Fatalf("ParseRepo(%q) = %q, but %q parses as %q, %v", s, r, r.String(), again, err)
		}
	})
}

func TestParseOID(t *testing.T) {
	hex := "0123456789abcdef0123456789abcdef01234567"
	oid, err := ParseOID(hex)
	if err != nil || oid.String() != hex || oid.Short() != "0123456" || oid.IsZero() {
		t.Fatalf("ParseOID = %v, %v", oid, err)
	}
	z, err := ParseOID(strings.Repeat("0", 40))
	if err != nil || !z.IsZero() {
		t.Fatalf("ZeroOID parse = %v, %v", z, err)
	}
	for _, bad := range []string{"", "1234", strings.ToUpper(hex), strings.Repeat("g", 40)} {
		if _, err := ParseOID(bad); err == nil {
			t.Errorf("ParseOID(%q) accepted", bad)
		}
	}
}

func TestParseKeyRef(t *testing.T) {
	for _, good := range []struct {
		in, backend, path string
	}{
		{"tpm:/var/lib/hallpass/tok", "tpm", "/var/lib/hallpass/tok"},
		{"sealed:/var/db/hallpass/tok", "sealed", "/var/db/hallpass/tok"},
		{"file:/tmp/x", "file", "/tmp/x"},
	} {
		got, err := ParseKeyRef(good.in)
		if err != nil || got.Backend != good.backend || got.Path != good.path || got.String() != good.in {
			t.Errorf("ParseKeyRef(%q) = %+v, %v", good.in, got, err)
		}
	}
	for _, bad := range []string{"", "file:relative", "keychain:/a", "/abs/path"} {
		if _, err := ParseKeyRef(bad); err == nil {
			t.Errorf("ParseKeyRef(%q) accepted", bad)
		}
	}
}
