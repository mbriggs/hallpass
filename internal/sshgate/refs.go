package sshgate

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"

	"github.com/mbriggs/hallpass/internal/gitpolicy"
	"github.com/mbriggs/hallpass/internal/gitref"
)

type defaultRef struct {
	name string
	head gitref.OID
}

// stale refuses each command that doesn't start from where GitHub's ref
// list has its ref: an update or delete whose old commit isn't the ref's,
// and a create of a ref that exists. git takes the old commit from that
// list, so its pushes always match. The ledger check passes a command
// whose old commit is the one agents last pushed, and counts on GitHub to
// apply it only while the branch still points there. receive-pack doesn't
// compare a delete's old commit once that commit is gone from the repo, so
// a delete could remove a branch the user has since made their own. The
// broker compares it here and doesn't count on GitHub to.
func stale(p gitpolicy.Push, adv []byte) map[string]string {
	refused := map[string]string{}
	for _, u := range p.Updates {
		at := refOID(adv, u.Ref)
		switch {
		case u.Create() && !at.IsZero():
			refused[u.Ref] = "GitHub already has this branch; fetch and push again"
		case !u.Create() && at.IsZero():
			refused[u.Ref] = "GitHub doesn't have this branch; fetch and push again"
		case !u.Create() && at != u.Old:
			refused[u.Ref] = "this push starts from " + u.Old.Short() + ", and GitHub has the branch at " + at.Short() + "; fetch and push again"
		}
	}
	return refused
}

// refOID finds ref's commit in a ref list, or gitref.ZeroOID when the list
// doesn't have it, as for an empty repo.
func refOID(adv []byte, ref string) gitref.OID {
	r := bufio.NewReader(bytes.NewReader(adv))
	for {
		line, kind, err := pkt(r)
		if err != nil || kind == flush {
			return gitref.ZeroOID
		}
		if oid, ok := matchRefLine(line, ref); ok {
			return oid
		}
	}
}

func matchRefLine(line []byte, ref string) (gitref.OID, bool) {
	line, _, _ = bytes.Cut(bytes.TrimSuffix(line, []byte("\n")), []byte{0})
	oidBytes, name, ok := bytes.Cut(line, []byte(" "))
	if ok && string(name) == ref {
		if parsed, err := gitref.ParseOIDBytes(oidBytes); err == nil {
			return parsed, true
		}
	}
	return gitref.ZeroOID, false
}

// maxAdvertisement bounds the total receive-pack ref list buffered in memory
// so a hostile or broken upstream cannot exhaust memory.
const maxAdvertisement = 16 << 20

// maxDefaultStream bounds total bytes streamed while scanning upload-pack's
// advertisement for HEAD and its target ref in O(1) memory.
const maxDefaultStream = 256 << 20

// readAdvertisement reads receive-pack's ref list, up to its flush packet.
func readAdvertisement(r *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, err
		}
		n, err := parsePktLen(hdr)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			if buf.Len()+4 > maxAdvertisement {
				return nil, errors.New("ref list is too large")
			}
			buf.Write(hdr[:])
			return buf.Bytes(), nil
		}
		if n < 4 || n > 65520 {
			return nil, errors.New("malformed pkt-line")
		}
		if buf.Len()+n > maxAdvertisement {
			return nil, errors.New("ref list is too large")
		}
		buf.Write(hdr[:])
		if _, err := io.CopyN(&buf, r, int64(n-4)); err != nil {
			return nil, err
		}
	}
}

// defaultBranch reads HEAD's target and its commit OID from upload-pack's ref
// list, on a second session over the same connection. name is "" only for an
// empty repo.
func (s *Server) defaultBranch(client *ssh.Client, repo gitref.Repo) (defaultRef, error) {
	sess, err := client.NewSession()
	if err != nil {
		return defaultRef{}, err
	}
	defer sess.Close()
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Start(fmt.Sprintf("git-upload-pack '%s/%s.git'", repo.Owner, repo.Name)); err != nil {
		return defaultRef{}, err
	}
	ref, err := readDefaultRef(bufio.NewReader(stdout))
	_, _ = stdin.Write([]byte("0000"))
	stdin.Close()
	if err != nil {
		return defaultRef{}, err
	}
	return ref, nil
}

// readDefaultRef streams upload-pack's ref advertisement one pkt-line at a
// time in O(1) memory, returning HEAD's target branch and commit OID. It stops
// as soon as both are found so repos with huge refs/pull/* lists do not need
// to be buffered or scanned past refs/heads/. A list with no HEAD is an empty
// repo only when it lists no refs either.
func readDefaultRef(r *bufio.Reader) (defaultRef, error) {
	var (
		name     string
		haveName bool
		head     gitref.OID
		sawRef   bool
		total    int64
		lineBuf  []byte
	)
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return defaultRef{}, err
		}
		n, err := parsePktLen(hdr)
		if err != nil {
			return defaultRef{}, err
		}
		if n == 0 {
			break
		}
		if n < 4 || n > 65520 {
			return defaultRef{}, errors.New("malformed pkt-line")
		}
		total += int64(n)
		if total > maxDefaultStream {
			return defaultRef{}, errors.New("ref list is too large")
		}
		payloadLen := n - 4
		if cap(lineBuf) < payloadLen {
			lineBuf = make([]byte, payloadLen)
		} else {
			lineBuf = lineBuf[:payloadLen]
		}
		if _, err := io.ReadFull(r, lineBuf); err != nil {
			return defaultRef{}, err
		}
		if !haveName {
			if _, after, ok := bytes.Cut(lineBuf, []byte("symref=HEAD:refs/heads/")); ok {
				end := bytes.IndexAny(after, " \n\x00")
				if end < 0 {
					end = len(after)
				}
				if end == 0 {
					return defaultRef{}, errors.New("GitHub's ref list names an empty default branch")
				}
				name = string(after[:end])
				haveName = true
			}
		}
		if bytes.Contains(lineBuf, []byte(" refs/")) {
			sawRef = true
		}
		if haveName && head.IsZero() {
			if oid, ok := matchRefLine(lineBuf, "refs/heads/"+name); ok {
				head = oid
				return defaultRef{name: name, head: head}, nil
			}
		}
	}
	if !haveName {
		if sawRef {
			return defaultRef{}, errors.New("GitHub's ref list has branches but no default branch")
		}
		return defaultRef{}, nil
	}
	return defaultRef{name: name, head: head}, nil
}

// headBranch reads the default branch from an upload-pack ref list.
func headBranch(adv []byte) (string, error) {
	ref, err := readDefaultRef(bufio.NewReader(bytes.NewReader(adv)))
	return ref.name, err
}
