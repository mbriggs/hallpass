package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mbriggs/hallpass/internal/config"
)

// GitHub sends a PR as a diff to a client that asks for one. Where the policy
// denies some files, the client gets JSON, with the lines a comment quotes
// taken out.
func TestContentsDenyKeepsDiffsOut(t *testing.T) {
	t.Parallel()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Accept"), "diff") {
			io.WriteString(w, "+secret line")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"number":1,"diff_hunk":"+secret line"}`)
	}))
	t.Cleanup(up.Close)
	client := ghClient(t, up.URL,
		config.Repo{Match: "acme/widgets", Deny: []config.Grant{"read:contents/secrets/**"}},
		config.Repo{Match: "acme/open"})
	for path, secret := range map[string]bool{
		"acme/widgets/pulls/1": false, "acme/widgets/pulls/comments/1": false, "acme/open/pulls/1": true,
	} {
		req, _ := http.NewRequest(http.MethodGet, "http://api.github.com/repos/"+path, nil)
		req.Header.Set("Accept", "application/vnd.github.v3.diff")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "secret") != secret {
			t.Errorf("%s: %d %s", path, resp.StatusCode, body)
		}
	}
}
