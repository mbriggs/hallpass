package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Revision identifies the file c was loaded from, down to the byte.
func (c *Config) Revision() string { return c.revision }

func revisionOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ErrChanged means another command wrote the config after this one read it.
var ErrChanged = errors.New("the config changed while this command ran, so it changed nothing. Run it again")

// Write saves the config with nothing to publish.
func (c *Config) Write(path string) error { return c.Commit(path, nil) }

// Commit saves the config, then runs publish, which writes what other
// programs read from it, before another command can save. Without that, a
// slower command could publish an older config over a newer one's.
func (c *Config) Commit(path string, publish func() error) error {
	return c.locked(path, func() error {
		if err := c.save(path); err != nil {
			return err
		}
		if publish == nil {
			return nil
		}
		return publish()
	})
}

// Publish runs publish as Commit does, and leaves the config file alone.
func (c *Config) Publish(path string, publish func() error) error {
	return c.locked(path, publish)
}

// locked runs do while no other command can save path, and refuses when one
// did since c was loaded.
func (c *Config) locked(path string, do func() error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // clients read the config as any user; it holds no secrets
		return err
	}
	// Only root can open the lock. An agent could hold one on the directory or
	// the config, which anyone can read, and keep root from revoking anything.
	lock, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("locking %s.lock: %w", path, err)
	}
	if c.path == path {
		b, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		if revisionOf(b) != c.revision {
			return ErrChanged
		}
	}
	return do()
}
