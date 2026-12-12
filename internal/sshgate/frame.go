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
