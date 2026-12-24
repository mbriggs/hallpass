package apipolicy

import (
	"strings"

	"github.com/mbriggs/hallpass/internal/gitref"
)

// fileReads are the routes besides contents/** that answer with what files
// say: blobs by ID, READMEs, and the patches in a comparison or a PR.
var fileReads = []string{"git/blobs/*", "readme", "readme/**", "compare/**", "pulls/#/files"}

// commitDetails are the routes under a commit that say nothing of its files.
// The commit itself carries a patch of each.
var commitDetails = []string{"/status", "/statuses", "/check-runs", "/check-suites", "/pulls", "/comments"}

// readsFiles reports whether a read answers with file contents that a deny
// of contents/... wouldn't match by path.
func readsFiles(rest []string) bool {
	if anyMatch(rest, fileReads) {
		return true
	}
	if !match(rest, "commits/**") {
		return false
	}
	path := strings.Join(rest[1:], "/")
	for _, d := range commitDetails {
		if name, ok := strings.CutSuffix(path, d); ok && name != "" {
			return false
		}
	}
	return true
}

// denyFiles applies a policy that denies reading some of repo's files to a
// read the built-in tables allow. It refuses other ways to a file, since the
// broker can't tell which file they'd show, and keeps diffs out of the rest:
// GitHub sends a PR as a diff to a client that asks for one, and a review
// comment quotes the lines it's on.
func (g *Grants) denyFiles(repo gitref.Repo, rest []string, up *Upstream) error {
	from := g.deniesContents(repo)
	if from == "" {
		return nil
	}
	if readsFiles(rest) {
		return errorf("hallpass doesn't read %s in %s, which could show any file: the policy for %s denies reading some of them", pattern(rest), repo, from)
	}
	hideDiffs(rest, up)
	return nil
}

// hideDiffs keeps diffs out of the answer to a request about a PR.
func hideDiffs(rest []string, up *Upstream) {
	if len(rest) > 0 && rest[0] == "pulls" {
		up.JSON = true
		up.Strip = append(up.Strip, "diff_hunk")
	}
}
