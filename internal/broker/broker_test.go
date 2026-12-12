package broker

import (
	"bytes"
	"testing"

	"github.com/mbriggs/hallpass/internal/config"
)

func TestCredsCloseWipesToken(t *testing.T) {
	raw := []byte("ghp_secret_token_value")
	c := Creds{Token: raw}
	c.Close()
	if c.Token != nil {
		t.Errorf("Token = %v, want nil", c.Token)
	}
	if !bytes.Equal(raw, make([]byte, len(raw))) {
		t.Errorf("backing array not wiped: %q", raw)
	}
}

func TestNewServerRequiresConfig(t *testing.T) {
	if _, err := NewServer(Options{}); err == nil {
		t.Fatal("NewServer accepted nil Config")
	}
	if _, err := NewServer(Options{Config: &config.Config{}}); err != nil {
		t.Fatalf("NewServer rejected valid Options: %v", err)
	}
}

func TestNewServerClonesAndSyncsToken(t *testing.T) {
	creds := Creds{Token: []byte("ghp_owned_copy")}
	srv, err := NewServer(Options{Config: &config.Config{}, Creds: creds})
	if err != nil {
		t.Fatal(err)
	}
	// Closing caller's creds must not wipe the server's owned copy.
	creds.Close()
	if got := srv.token(); got != "ghp_owned_copy" {
		t.Fatalf("server token after caller creds.Close() = %q, want ghp_owned_copy", got)
	}
	// Concurrent token reads and Close() must be race-free.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			_ = srv.token()
		}
	}()
	srv.Close()
	<-done
	if got := srv.token(); got != "" {
		t.Fatalf("server token after srv.Close() = %q, want empty", got)
	}
}
