package proxy

import (
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mbriggs/hallpass/internal/gitref"
)

// serveAnonymous sends a read hallpass doesn't cover to GitHub without the
// token, so GitHub shows only what anyone could fetch. When GitHub won't show
// it, or the policy denies anonymous reads, gh gets why.
func (s *Server) serveAnonymous(w http.ResponseWriter, r *http.Request, path string, repo *gitref.Repo, why string, log *slog.Logger, refuse func(int, string)) {
	if !s.cfg.Anonymous(repo) {
		refuse(http.StatusForbidden, why)
		return
	}
	up, err := http.NewRequestWithContext(r.Context(), http.MethodGet, s.cfg.API()+path, nil)
	if err != nil {
		refuse(http.StatusInternalServerError, err.Error())
		return
	}
	copyHeaders(up.Header, r.Header, "Accept", "User-Agent", "X-GitHub-Api-Version", "If-None-Match", "Time-Zone")
	// No Authorization header, and no rates.note: the anonymous limit is the
	// machine's address's, not the token's.
	resp, err := s.upstream.Do(up)
	if err != nil {
		refuse(http.StatusBadGateway, "couldn't reach GitHub: "+err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 3 && resp.StatusCode != http.StatusNotModified {
		// gh can't follow a redirect itself: everything it sends comes to
		// this socket, which forwards only to api.github.com.
		resp.Body.Close()
		if resp, err = s.followStorage(r.Context(), resp.Header.Get("Location")); err != nil {
			refuse(http.StatusBadGateway, err.Error())
			return
		}
		defer resp.Body.Close()
	}
	switch {
	case resp.Header.Get("X-RateLimit-Remaining") == "0" && (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests):
		reset, _ := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64)
		refuse(http.StatusTooManyRequests, "GitHub's limit on requests without a token is used up until "+time.Unix(reset, 0).Format("15:04")+". "+why)
		return
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound:
		refuse(http.StatusForbidden, "Without a token, GitHub answered "+resp.Status+". "+why)
		return
	}
	copyHeaders(w.Header(), resp.Header, "Content-Type", "Content-Encoding", "ETag", "Last-Modified", "Link",
		"X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Reset", "X-RateLimit-Used", "X-RateLimit-Resource",
		"X-GitHub-Request-Id", "Retry-After")
	s.repoLinks(w.Header(), repo)
	w.WriteHeader(resp.StatusCode)
	flushCopy(w, w, resp.Body)
	log.Info("allowed", "status", resp.StatusCode)
}

// linkURL is a URL in a Link header, as gh reads them: <URL>; rel="next".
var linkURL = regexp.MustCompile(`<([^>]*)>`)

// repoLinks rewrites the pagination links GitHub sends with a repo's
// answer. GitHub points them at the repo by ID, as
// /repositories/ID/pulls?page=2, which the classifier treats as outside any
// repo and sends without the token. Under /repos/OWNER/NAME instead, the
// next page is classified and checked like the first. Other links, and the
// rest of the header, stay as GitHub sent them.
func (s *Server) repoLinks(h http.Header, repo *gitref.Repo) {
	links := h.Values("Link")
	if repo == nil || len(links) == 0 {
		return
	}
	api := s.cfg.API()
	h.Del("Link")
	for _, l := range links {
		h.Add("Link", linkURL.ReplaceAllStringFunc(l, func(m string) string {
			rest, ok := strings.CutPrefix(m[1:len(m)-1], api+"/repositories/")
			if !ok {
				return m
			}
			id, tail, ok := strings.Cut(rest, "/")
			if !ok || id == "" || strings.Trim(id, "0123456789") != "" {
				return m
			}
			return "<" + api + "/repos/" + repo.Owner + "/" + repo.Name + "/" + tail + ">"
		}))
	}
}
