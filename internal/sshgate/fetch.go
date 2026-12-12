package sshgate

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/mbriggs/hallpass/internal/gitpolicy"
	"github.com/mbriggs/hallpass/internal/gitref"
)

// parsePktLen parses a strict 4-hex-digit git pkt-line length header.
func parsePktLen(hdr [4]byte) (int, error) {
	n := 0
	for _, b := range hdr {
		var d int
		switch {
		case b >= '0' && b <= '9':
			d = int(b - '0')
		case b >= 'a' && b <= 'f':
			d = int(b-'a') + 10
		case b >= 'A' && b <= 'F':
			d = int(b-'A') + 10
		default:
			return 0, errors.New("malformed pkt-line")
		}
		n = n<<4 | d
	}
	return n, nil
}

// noThin adds the no-thin capability to receive-pack's ref list, so the
// client's pack carries every delta base itself and the broker can read
// every object in it.
func noThin(adv []byte) []byte {
	if len(adv) < 4 {
		return adv
	}
	n, err := parsePktLen([4]byte(adv[:4]))
	if err != nil || n <= 4 || n > len(adv) {
		return adv
	}
	line := adv[4:n]
	_, rest, ok := bytes.Cut(line, []byte{0})
	if !ok {
		return adv
	}
	caps := bytes.Fields(bytes.TrimSuffix(rest, []byte("\n")))
	if slices.ContainsFunc(caps, func(c []byte) bool { return bytes.Equal(c, []byte("no-thin")) }) {
		return adv
	}
	body := bytes.TrimSuffix(line, []byte("\n"))
	sep := " no-thin\n"
	if len(caps) == 0 {
		sep = "no-thin\n"
	}
	body = append(append([]byte{}, body...), sep...)
	var out bytes.Buffer
	fmt.Fprintf(&out, "%04x", len(body)+4)
	out.Write(body)
	out.Write(adv[n:])
	return out.Bytes()
}

// fetchTrees asks GitHub for commits and their trees, without blobs, with a
// protocol v2 fetch over a new session on client.
func fetchTrees(client *ssh.Client, repo gitref.Repo, commits []gitref.OID) (map[gitref.OID]gitpolicy.Object, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	if err := sess.Setenv("GIT_PROTOCOL", "version=2"); err != nil {
		return nil, fmt.Errorf("GitHub didn't accept protocol v2: %w", err)
	}
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Start(fmt.Sprintf("git-upload-pack '%s/%s.git'", repo.Owner, repo.Name)); err != nil {
		return nil, err
	}
	r := bufio.NewReader(stdout)

	const maxFetchCaps = 1 << 20
	caps := map[string]string{}
	capBytes := 0
	for {
		line, kind, err := pkt(r)
		if err != nil {
			return nil, err
		}
		if kind == flush {
			break
		}
		capBytes += len(line) + 4
		if capBytes > maxFetchCaps {
			return nil, errors.New("GitHub's capability list is too large")
		}
		k, v, _ := strings.Cut(strings.TrimSuffix(string(line), "\n"), "=")
		caps[k] = v
	}
	if !strings.Contains(" "+caps["fetch"]+" ", " filter ") || !strings.Contains(" "+caps["fetch"]+" ", " shallow ") {
		return nil, errors.New("GitHub's fetch doesn't offer filter and shallow")
	}
	var req bytes.Buffer
	put := func(s string) { fmt.Fprintf(&req, "%04x%s", len(s)+4, s) }
	put("command=fetch\n")
	if caps["object-format"] != "" {
		put("object-format=sha1\n")
	}
	req.WriteString("0001")
	put("no-progress\n")
	put("deepen 1\n")
	put("filter blob:none\n")
	for _, c := range commits {
		put("want " + c.String() + "\n")
	}
	put("done\n")
	req.WriteString("0000")
	if _, err := stdin.Write(req.Bytes()); err != nil {
		return nil, err
	}
	stdin.Close()

	// The response is sections: shallow-info, then packfile, whose lines
	// carry the pack on side-band 1. ReadPack reads the pack as it arrives,
	// so only what it keeps stays in memory.
	pr, pw := io.Pipe()
	type result struct {
		p   *gitpolicy.Pack
		err error
	}
	done := make(chan result, 1)
	go func() {
		p, err := gitpolicy.ReadPack(pr)
		// Take whatever follows, so the loop below never blocks on a
		// reader that has stopped.
		_, _ = io.Copy(io.Discard, pr)
		done <- result{p, err}
	}()
	fail := func(err error) (map[gitref.OID]gitpolicy.Object, error) {
		pw.CloseWithError(err)
		<-done
		return nil, err
	}
	inPack := false
	var n int
	for {
		line, kind, err := pkt(r)
		if err != nil {
			return fail(err)
		}
		switch {
		case kind == flush:
			_ = pw.Close()
			res := <-done
			if res.err != nil {
				return nil, res.err
			}
			return res.p.Objects, nil
		case kind == delim:
		case !inPack && string(line) == "packfile\n":
			inPack = true
		case inPack && len(line) > 0:
			switch line[0] {
			case 1:
				if n += len(line) - 1; n > 1<<30 {
					return fail(errors.New("GitHub's answer is too large"))
				}
				_, _ = pw.Write(line[1:])
			case 3:
				return fail(fmt.Errorf("GitHub: %s", strings.TrimSpace(string(line[1:]))))
			}
		}
	}
}

const (
	data = iota
	flush
	delim
)

// pkt reads one pkt-line, telling flush (0000) and delim (0001) packets
// apart from data.
func pkt(r io.Reader) ([]byte, int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, 0, err
	}
	n, err := parsePktLen(hdr)
	if err != nil {
		return nil, 0, err
	}
	switch {
	case n == 0:
		return nil, flush, nil
	case n == 1:
		return nil, delim, nil
	case n < 4 || n > 65520:
		return nil, 0, errors.New("malformed pkt-line")
	}
	buf := make([]byte, n-4)
	_, err = io.ReadFull(r, buf)
	return buf, data, err
}
