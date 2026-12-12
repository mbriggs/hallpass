package wire

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestFrameRoundTripAndBounds(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, FrameStdout, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	kind, data, err := ReadFrame(&buf)
	if err != nil || kind != FrameStdout || string(data) != "hello" {
		t.Fatalf("ReadFrame = (%d, %q, %v), want (%d, %q, nil)", kind, data, err, FrameStdout, "hello")
	}
	if err := WriteFrame(&buf, FrameStdout, make([]byte, MaxFrame+1)); err == nil {
		t.Error("WriteFrame accepted oversized payload")
	}
	var hdr [5]byte
	hdr[0] = FrameStdout
	binary.BigEndian.PutUint32(hdr[1:], MaxFrame+1)
	if _, _, err := ReadFrame(bytes.NewReader(hdr[:])); err == nil {
		t.Error("ReadFrame accepted oversized header")
	}
}

func TestParseSSHCommand(t *testing.T) {
	svc, raw, err := ParseSSHCommand("git-upload-pack '/acme/widgets.git'")
	if err != nil || svc != "git-upload-pack" || raw != "/acme/widgets.git" {
		t.Fatalf("ParseSSHCommand = (%q, %q, %v)", svc, raw, err)
	}
	if _, _, err := ParseSSHCommand("sh -c id"); err == nil {
		t.Error("ParseSSHCommand accepted arbitrary shell command")
	}
}
