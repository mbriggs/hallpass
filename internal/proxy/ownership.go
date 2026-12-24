package proxy

import (
	"context"
	"encoding/json"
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
	s.noteRate(resp)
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
