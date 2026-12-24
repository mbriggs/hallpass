package system

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// App is the Mac app. It isn't in /Applications, which admin users can write
// to, so an agent could put another app in its place there.
const App = "/opt/hallpass/Hallpass.app"

// maxApp bounds what a build that isn't the app could fill the disk with.
const maxApp = 200 << 20

// OpenApp opens the Mac app.
func OpenApp() error {
	if _, err := os.Stat(App); err != nil {
		return fmt.Errorf("the Mac app isn't installed at %s. make install builds it when Xcode is installed", App)
	}
	return exec.Command("/usr/bin/open", App).Run()
}

// InstallApp installs the app that was built beside the running executable, if
// there is one. The build belongs to uid, who could change it while root reads
// it, for example to a link to a file only root can read. So a process running
// as uid reads it, and root only writes what that process sends.
func InstallApp(uid uint32) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	src := filepath.Join(filepath.Dir(self), "Hallpass.app")
	if _, err := os.Lstat(src); src == App || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	gid, err := sudoID("SUDO_GID")
	if err != nil {
		return err
	}
	as := &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}}
	return replaceApp(src, App, as, func(app string) error {
		if out, err := exec.Command("/usr/bin/codesign", "--verify", "--strict", app).CombinedOutput(); err != nil {
			return fmt.Errorf("the build isn't signed properly: %s", out)
		}
		return nil
	})
}

// replaceApp puts a copy of src at dst in one step, once check accepts the
// copy. Until then dst stays as it was.
func replaceApp(src, dst string, as *syscall.SysProcAttr, check func(string) error) error {
	// A directory of its own, so another install can't change what check saw.
	stage, err := os.MkdirTemp(filepath.Dir(dst), filepath.Base(dst)+".")
	if err != nil {
		return err
	}
	// After the swap, this holds the app that was there before.
	defer func() { _ = os.RemoveAll(stage) }()
	tmp := filepath.Join(stage, "app")
	if err := copyApp(src, tmp, as); err != nil {
		return err
	}
	if err := check(tmp); err != nil {
		return err
	}
	if _, err := os.Lstat(dst); errors.Is(err, fs.ErrNotExist) {
		return os.Rename(tmp, dst)
	}
	return unix.RenamexNp(tmp, dst, unix.RENAME_SWAP)
}

// copyApp has tar read src as the user in as, and writes the files to dst.
func copyApp(src, dst string, as *syscall.SysProcAttr) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/tar", "--no-xattrs", "--no-mac-metadata", "-cf", "-", "-C", src, ".")
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.SysProcAttr = as
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	unpackErr := unpackApp(out, dst)
	if unpackErr != nil {
		cancel() // tar may be waiting for a reader
	}
	return errors.Join(unpackErr, cmd.Wait())
}

// unpackApp writes the directories and files in a tar stream to dst, which
// only their owner can change. It takes nothing else, so no link in the stream
// can lead a later file out of dst.
func unpackApp(r io.Reader, dst string) error {
	if err := os.Mkdir(dst, 0o755); err != nil { //nolint:gosec // every user runs the app
		return err
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	limited := io.LimitReader(r, maxApp)
	t := tar.NewReader(limited)
	left := int64(maxApp)
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			_, err := io.Copy(io.Discard, limited) // tar pads its output
			return err
		}
		if err != nil {
			return err
		}
		// A sparse file is far larger here than in the stream.
		if left -= h.Size; left < 0 {
			return fmt.Errorf("the app is larger than %d MB", maxApp>>20)
		}
		name := filepath.Clean(h.Name)
		switch {
		case name == ".":
		case h.Typeflag == tar.TypeDir:
			err = root.Mkdir(name, 0o755)
		case h.Typeflag == tar.TypeReg:
			err = unpackFile(t, root, name)
		default:
			err = fmt.Errorf("%s isn't a file or a directory", name)
		}
		if err != nil {
			return err
		}
	}
}

func unpackFile(r io.Reader, root *os.Root, name string) error {
	out, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, r)
	return errors.Join(err, out.Close())
}
