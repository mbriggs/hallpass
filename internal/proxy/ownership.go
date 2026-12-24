package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/mbriggs/hallpass/internal/gitref"
)

// OwnPR verifies the token user's open PR at the exact advertised tip.
// Repository identity comes from GitHub, never from commit metadata.
func (s *Server) OwnPR(ctx context.Context, repo gitref.Repo, branch, tip string) bool {
	login := s.cfg.TokenLogin()
	if !s.hasToken() || login == "" {
		return false
	}
	q := url.Values{"state": {"open"}, "head": {repo.Owner + ":" + branch}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.API()+"/repos/"+repo.String()+"/pulls?"+q.Encode(), nil)
	if err != nil {
		return false
	}
	auth, ok := s.authHeader()
	if !ok {
		return false
	}
	req.Header.Set("Authorization", auth)
	resp, err := s.upstream.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	s.rates.note(resp)
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var prs []struct {
		State string
		User  struct{ Login string }
		Head  struct {
			Ref, SHA string
			Repo     struct {
				FullName string `json:"full_name"`
			}
		}
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&prs) != nil {
		return false
	}
	for _, pr := range prs {
		if pr.State == "open" && strings.EqualFold(pr.User.Login, login) && pr.Head.Ref == branch && pr.Head.SHA == tip && strings.EqualFold(pr.Head.Repo.FullName, repo.String()) {
			return true
		}
	}
	return false
}

// authored reports whether the token's user wrote the object at path, and
// whether it's a PR, which GitHub also serves on the issues routes.
func (s *Server) authored(ctx context.Context, path string) (ok, isPR bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.API()+path, nil)
	if err != nil {
		return false, false, err
	}
	auth, hasAuth := s.authHeader()
	if !hasAuth {
		return false, false, errors.New("hallpass has no GitHub token available")
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "hallpass")
	resp, err := s.upstream.Do(req)
	if err != nil {
		return false, false, err
	}
	defer resp.Body.Close()
	s.rates.note(resp)
	if resp.StatusCode != http.StatusOK {
		return false, false, errors.New("GitHub answered " + resp.Status)
	}
	var obj struct {
		User struct{ Login string } `json:"user"`
		// An issue that is a PR has a pull_request object.
		PullRequest *struct{} `json:"pull_request"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&obj); err != nil {
		return false, false, err
	}
	login := s.cfg.TokenLogin()
	if login == "" || obj.User.Login == "" {
		return false, false, errors.New("missing author or token login")
	}
	return strings.EqualFold(obj.User.Login, login), obj.PullRequest != nil, nil
}
