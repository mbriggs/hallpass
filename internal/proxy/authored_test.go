package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mbriggs/hallpass/internal/config"
	"github.com/mbriggs/hallpass/internal/gitref"
	"github.com/mbriggs/hallpass/internal/peer"
)

// GitHub serves PRs on the issues routes too, so editing one there needs
// pr.edit, as editing it on the pulls route does. By default, agents may edit
// only what the token user wrote.
func TestIssueEditOfAPRNeedsPREdit(t *testing.T) {
	t.Parallel()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "GET /repos/acme/widgets/issues/7":
			io.WriteString(w, `{"number":7,"user":{"login":"mbriggs"},"pull_request":{"url":"x"}}`)
		case "GET /repos/acme/widgets/issues/8":
			io.WriteString(w, `{"number":8,"user":{"login":"mbriggs"}}`)
		case "GET /repos/acme/widgets/issues/9":
			io.WriteString(w, `{"number":9,"user":{"login":"someoneelse"}}`)
		default:
			io.WriteString(w, `{}`)
		}
	}))
	t.Cleanup(up.Close)
	client := ghClient(t, up.URL, config.Repo{Match: "acme/widgets", Deny: []config.Grant{"pr.edit"}})
	for _, c := range []struct {
		n      string
		status int
		why    string
	}{
		{"7", 403, "policy allow pr.edit"},
		{"8", 200, ""},
		// Other authors require a separate grant.
		{"9", 403, "you wrote"},
	} {
		req, _ := http.NewRequest(http.MethodPatch, "http://api.github.com/repos/acme/widgets/issues/"+c.n, strings.NewReader(`{"title":"changed"}`))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != c.status || !strings.Contains(string(body), c.why) {
			t.Errorf("PATCH issues/%s: %d %s", c.n, resp.StatusCode, body)
		}
	}
}

func TestOtherIssueGrant(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch {
			io.WriteString(w, `{}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/8") {
			io.WriteString(w, `{"user":{"login":"other"},"pull_request":{}}`)
			return
		}
		io.WriteString(w, `{"user":{"login":"other"}}`)
	}))
	defer up.Close()
	for _, tc := range []struct {
		n    string
		deny []config.Grant
		want int
	}{{"7", nil, 200}, {"7", []config.Grant{"issue.edit"}, 403}, {"8", nil, 403}} {
		client := ghClient(t, up.URL, config.Repo{Match: "acme/widgets", Allow: []config.Grant{"issue.edit-others"}, Deny: tc.deny})
		req, _ := http.NewRequest(http.MethodPatch, "http://api.github.com/repos/acme/widgets/issues/"+tc.n, strings.NewReader(`{"title":"update"}`))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%+v: %d", tc, resp.StatusCode)
		}
	}
}

func TestOwnPR(t *testing.T) {
	const pr = `[{"state":"open","user":{"login":"ME"},"head":{"ref":"fix/a","sha":"abc","repo":{"full_name":"acme/widgets"}}}]`
	for _, replace := range []string{"", "open", "ME", "fix/a", "abc", "acme/widgets"} {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("head") != "acme:fix/a" || r.URL.Query().Get("state") != "open" {
				t.Error(r.URL)
			}
			if replace == "" {
				io.WriteString(w, pr)
			} else {
				io.WriteString(w, strings.Replace(pr, replace, "other", 1))
			}
		}))
		s := mustServer(t, Options{Config: &config.Config{APIURL: up.URL, Token: &config.Token{Login: "me"}}, Token: []byte(testToken)})
		got := s.OwnPR(t.Context(), gitref.Repo{Owner: "acme", Name: "widgets"}, "fix/a", "abc")
		up.Close()
		if got != (replace == "") {
			t.Error(replace, got)
		}
	}
}

// A grant that ends while GitHub says who wrote an issue doesn't cover the
// edit after it.
func TestGrantEndsMidWrite(t *testing.T) {
	t.Parallel()
	expires := time.Now().Add(1500 * time.Millisecond)
	var asked, edited atomic.Bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch {
			edited.Store(true)
		} else {
			asked.Store(true)
			time.Sleep(time.Until(expires) + 50*time.Millisecond)
		}
		io.WriteString(w, `{"number":9,"user":{"login":"someoneelse"}}`)
	}))
	t.Cleanup(up.Close)
	client := serveGH(t, "unix", mustServer(t, Options{
		Config: &config.Config{
			Token: &config.Token{Login: "mbriggs"}, APIURL: up.URL,
			Repos: []config.Repo{{Match: "acme/widgets"}},
			Timed: []config.TimedGrant{{Repo: "acme/widgets", Allow: []config.Grant{"issue.edit-others"}, Expires: expires}},
		},
		Token:     []byte(testToken),
		Permitted: func(peer.Peer) bool { return true },
	}))
	req, _ := http.NewRequest(http.MethodPatch, "http://api.github.com/repos/acme/widgets/issues/9", strings.NewReader(`{"title":"changed"}`))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !asked.Load() || edited.Load() {
		t.Errorf("status %d, asked %v, edited %v", resp.StatusCode, asked.Load(), edited.Load())
	}
}
