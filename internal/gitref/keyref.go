package gitref

import (
	"fmt"
	"strings"
)

// KeyRef is a validated credential storage reference like "tpm:/var/lib/hallpass/x",
// "sealed:/var/db/hallpass/x", or "file:/var/lib/hallpass/x".
type KeyRef struct {
	Backend string
	Path    string
}

// ParseKeyRef parses and validates a credential storage reference.
func ParseKeyRef(ref string) (KeyRef, error) {
	backend, path, ok := strings.Cut(ref, ":")
	if !ok || (backend != "tpm" && backend != "sealed" && backend != "file") || !strings.HasPrefix(path, "/") {
		return KeyRef{}, fmt.Errorf("want tpm:/path, sealed:/path, or file:/path, got %q", ref)
	}
	return KeyRef{Backend: backend, Path: path}, nil
}

func (k KeyRef) String() string { return k.Backend + ":" + k.Path }
