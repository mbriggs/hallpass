// Package sshgate is where git over SSH reaches GitHub. git runs
// `hallpass ssh` as its ssh command. For github.com, the wrapper sends the
// remote command to the broker and relays its stdin and stdout. The broker
// opens the SSH connection to GitHub with its own key, runs exactly that
// command, checks pushes, and sends the output back. The wrapper never holds
// a key.
//
// The wrapper sends one JSON header line, then git's stdin, then closes its
// write side. The broker answers with frames: a type byte, a big-endian
// uint32 length, and the data. Type 1 is git's stdout, 2 is stderr, and 3
// carries the exit status in one byte and ends the stream.
package sshgate

import (
	"io"
	"sync"

	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/wire"
)

// ParseCommand reads the command git asks ssh to run, like
// "git-upload-pack 'owner/repo.git'".
func ParseCommand(cmd string) (service string, repo gitref.Repo, err error) {
	service, raw, err := wire.ParseSSHCommand(cmd)
	if err != nil {
		return "", gitref.Repo{}, err
	}
	repo, err = gitref.ParseRepo(raw)
	return service, repo, err
}

// out serializes frames from the goroutines relaying stdout and stderr.
type out struct {
	mu sync.Mutex
	w  io.Writer
	// advise fits the command a refusal suggests to the policy that refused.
	advise func(string) string
}

// say tells the user why hallpass refused or couldn't go on.
func (o *out) say(msg string) {
	if o.advise != nil {
		msg = o.advise(msg)
	}
	_ = o.frame(wire.FrameStderr, []byte("hallpass: "+msg+"\n"))
}

// frame writes data in as many frames as it takes, since GitHub's ref list
// for a repo with many refs can outgrow the largest frame ReadFrame takes.
func (o *out) frame(kind byte, data []byte) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for {
		c := min(len(data), 64<<10)
		if err := wire.WriteFrame(o.w, kind, data[:c]); err != nil {
			return err
		}
		if data = data[c:]; len(data) == 0 {
			return nil
		}
	}
}

func (o *out) writer(kind byte) io.Writer {
	return frameFunc(func(p []byte) error { return o.frame(kind, p) })
}

type frameFunc func([]byte) error

func (f frameFunc) Write(p []byte) (int, error) {
	if err := f(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// lenient writes to w until a write fails, then takes the rest and drops
// it, so a copy to several writers goes on after one of them is gone.
type lenient struct {
	w      io.Writer
	failed bool
}

func (l *lenient) Write(p []byte) (int, error) {
	if !l.failed {
		if _, err := l.w.Write(p); err != nil {
			l.failed = true
		}
	}
	return len(p), nil
}
