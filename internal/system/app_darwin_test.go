package system

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReplaceApp(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	binary := filepath.Join(dst, "Contents/MacOS/Hallpass")
	write := func(path, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	installed := func(want string) {
		t.Helper()
		if b, err := os.ReadFile(binary); err != nil || string(b) != want {
			t.Errorf("installed %q, %v; want %q", b, err, want)
		}
		if left, err := filepath.Glob(dst + ".*"); err != nil || len(left) > 0 {
			t.Errorf("the copy is still there: %v, %v", left, err)
		}
	}
	accept := func(string) error { return nil }

	write(filepath.Join(src, "Contents/MacOS/Hallpass"), "one")
	write(filepath.Join(src, "Contents/old"), "")
	if err := replaceApp(src, dst, nil, accept); err != nil {
		t.Fatal(err)
	}
	installed("one")
	if fi, err := os.Stat(binary); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("mode %v, %v", fi, err)
	}

	write(filepath.Join(src, "Contents/MacOS/Hallpass"), "two")
	if err := os.Remove(filepath.Join(src, "Contents/old")); err != nil {
		t.Fatal(err)
	}
	if err := replaceApp(src, dst, nil, func(string) error { return errors.New("unsigned") }); err == nil {
		t.Error("installed a copy that failed its check")
	}
	installed("one")
	if err := replaceApp(src, dst, nil, accept); err != nil {
		t.Fatal(err)
	}
	installed("two")
	if _, err := os.Stat(filepath.Join(dst, "Contents/old")); !os.IsNotExist(err) {
		t.Errorf("a file of the old app is still there: %v", err)
	}

	// A link or a pipe isn't followed or waited for, and a sparse file that
	// takes no space in the source can't fill the disk.
	odd := filepath.Join(src, "Contents/odd")
	write(filepath.Join(dir, "outside"), "not part of the app")
	for name, create := range map[string]func() error{
		"link": func() error { return os.Symlink(filepath.Join(dir, "outside"), odd) },
		"pipe": func() error { return syscall.Mkfifo(odd, 0o600) },
		"sparse file": func() error {
			write(odd, "")
			return os.Truncate(odd, maxApp+1)
		},
	} {
		if err := create(); err != nil {
			t.Fatal(err)
		}
		if err := replaceApp(src, dst, nil, accept); err == nil {
			t.Errorf("copied a %s", name)
		}
		installed("two")
		if err := os.Remove(odd); err != nil {
			t.Fatal(err)
		}
	}
}
