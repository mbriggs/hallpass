package broker

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/mbriggs/hallpass/internal/config"
)

// Listen returns the socket systemd passed in under name, or binds path
// itself. Sockets are world-connectable: the uid check in the broker decides
// who gets an answer, so nobody needs to join a group or log in again.
func Listen(name, path string) (net.Listener, error) {
	if os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid()) {
		n, _ := strconv.Atoi(os.Getenv("LISTEN_FDS"))
		names := strings.Split(os.Getenv("LISTEN_FDNAMES"), ":")
		for i := range n {
			if i < len(names) && names[i] == name {
				f := os.NewFile(uintptr(3+i), name)
				ln, err := net.FileListener(f)
				f.Close()
				return ln, err
			}
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // clients run as any user and must reach the socket directory; the broker checks each peer
		return nil, err
	}
	return bind(path)
}

// ListenProfile binds one of a profile's sockets, in a directory that's the
// profile's alone, so a container can mount it without the others. The
// directory stays when the broker restarts, because a mount follows the
// directory and not its name.
func ListenProfile(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := os.Mkdir(d, 0o755); err != nil && !os.IsExist(err) { //nolint:gosec // as in Listen
			return nil, err
		}
		fi, err := os.Lstat(d)
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("%s is not a directory", d)
		}
		// The service's umask takes away the access clients need.
		if err := os.Chmod(d, 0o755); err != nil { //nolint:gosec // as in Listen
			return nil, err
		}
	}
	return bind(path)
}

// Sweep deletes the sockets and the branch ledger of each profile that cfg no
// longer has, or has under the same name with another ID. A new profile then
// starts with no branches, and in a directory that an old container's mount
// doesn't lead to. It records the IDs of the profiles cfg has.
func Sweep(cfg *config.Config, sockets, state string) error {
	for _, dir := range []string{sockets, state} {
		left, err := os.ReadDir(dir)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		for _, e := range left {
			if p, err := cfg.FindProfile(e.Name()); err == nil {
				if id, err := profileID(state, p.Name); err != nil {
					return err
				} else if id == p.ID {
					continue
				}
			}
			// The sockets go first and the ID with the state, so a sweep
			// that stops halfway starts over.
			for _, d := range []string{sockets, state} {
				if err := os.RemoveAll(filepath.Join(d, e.Name())); err != nil {
					return err
				}
			}
		}
	}
	for _, p := range cfg.Profiles {
		if id, err := profileID(state, p.Name); err != nil {
			return err
		} else if id == p.ID {
			continue
		}
		if err := os.MkdirAll(filepath.Join(state, p.Name), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(state, p.Name, "id"), []byte(p.ID), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// profileID is the ID of the profile that the state kept under name is for,
// or "" when it has none. One it can't read is an error, since taking it for
// another profile's would delete the ledger.
func profileID(state, name string) (string, error) {
	b, err := os.ReadFile(filepath.Join(state, name, "id"))
	if os.IsNotExist(err) {
		return "", nil
	}
	return string(b), err
}

// bind listens on path, replacing a socket an earlier broker left.
func bind(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("removing stale socket: %w", err)
	}
	old := syscall.Umask(0o111)
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	return ln, err
}
