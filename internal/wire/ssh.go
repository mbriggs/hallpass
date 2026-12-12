package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// SSHHeader is the JSON line the SSH wrapper sends first on the SSH socket.
type SSHHeader struct {
	Service     string `json:"service"` // git-upload-pack or git-receive-pack
	Repo        string `json:"repo"`
	GitProtocol string `json:"git_protocol,omitempty"`
}

const (
	FrameStdout = 1
	FrameStderr = 2
	FrameExit   = 3

	// MaxFrame is the most data one SSH socket frame may carry.
	MaxFrame = 1 << 20
)

// WriteFrame writes one 5-byte-prefixed frame (kind + big-endian uint32 length + payload).
func WriteFrame(w io.Writer, kind byte, data []byte) error {
	if len(data) > MaxFrame {
		return errors.New("frame too large")
	}
	var hdr [5]byte
	hdr[0] = kind
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(data))) //nolint:gosec // checked against MaxFrame above
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

// ReadFrame reads one 5-byte-prefixed frame.
func ReadFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > MaxFrame {
		return 0, nil, errors.New("frame too large")
	}
	data := make([]byte, n)
	_, err := io.ReadFull(r, data)
	return hdr[0], data, err
}

var remoteCommand = regexp.MustCompile(`^(git-upload-pack|git-receive-pack) '(/?[A-Za-z0-9._/-]+)'$`)

// ParseSSHCommand parses the remote command git asks ssh to run, such as
// "git-upload-pack 'owner/repo.git'", returning the service and raw repo path.
func ParseSSHCommand(cmd string) (service, rawRepo string, err error) {
	m := remoteCommand.FindStringSubmatch(strings.TrimSpace(cmd))
	if m == nil {
		return "", "", fmt.Errorf("hallpass only runs git fetch and push over SSH, not %q", cmd)
	}
	return m[1], m[2], nil
}
