package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/mbriggs/hallpass/internal/github"
)

// OwnPR verifies the token user's open PR at the exact advertised tip.
// Repository identity comes from GitHub, never from commit metadata.
func (s *Server) OwnPR(ctx context.Context, repo github.Repo, branch, tip string) bool {
	if s.Token == "" || s.Config.Token == nil || s.Config.Token.Login == "" {
		return false
	}
	q := url.Values{"state": {"open"}, "head": {repo.Owner + ":" + branch}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Config.API()+"/repos/"+repo.String()+"/pulls?"+q.Encode(), nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "token "+s.Token)
	resp, err := s.upstream().Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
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
		if pr.State == "open" && strings.EqualFold(pr.User.Login, s.Config.Token.Login) && pr.Head.Ref == branch && pr.Head.SHA == tip && strings.EqualFold(pr.Head.Repo.FullName, repo.String()) {
			return true
		}
	}
	return false
}
