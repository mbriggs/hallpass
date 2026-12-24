package proxy

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// storageHosts are where GitHub redirects downloads of run logs, artifacts,
// and release assets. The URLs are signed, so they need no token. codeload
// serves the tarballs and zipballs an anonymous read redirects to. An entry
// with a leading dot matches the hosts under it, and one without matches
// only itself.
var storageHosts = []string{".actions.githubusercontent.com", ".blob.core.windows.net", "objects.githubusercontent.com", "release-assets.githubusercontent.com", "codeload.github.com"}

func storageHost(host string) bool {
	return slices.ContainsFunc(storageHosts, func(h string) bool {
		if strings.HasPrefix(h, ".") {
			return strings.HasSuffix(host, h)
		}
		return host == h
	})
}

func (s *Server) followStorage(ctx context.Context, loc string) (*http.Response, error) {
	u, err := url.Parse(loc)
	if err != nil || u.Scheme != "https" || (u.Port() != "" && u.Port() != "443") {
		return nil, errors.New("GitHub redirected somewhere hallpass doesn't follow")
	}
	// The slash keeps out hosts that start with the API's, like
	// api.github.com.evil.example and api.github.com@evil.example.
	if !storageHost(u.Hostname()) && !strings.HasPrefix(loc, s.cfg.API()+"/") {
		return nil, errors.New("GitHub redirected to " + u.Hostname() + ", which hallpass doesn't follow")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loc, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "hallpass")
	// A separate client, so the token can't follow.
	return s.storage.Do(req)
}
