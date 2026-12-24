// Command filesize fails when a Go file has outgrown its limit, so a file
// gets split while it's still easy to split.
//
//	go run ./tools/filesize
//
// Files that were over the limit when it was added have a ceiling of their
// own in ceilings. A ceiling only goes down: when a file shrinks well below
// it, filesize asks for the lower number.
package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	limit     = 500
	testLimit = 1000
	// slack is how far a file may shrink before its ceiling must follow.
	slack = 25
)

var ceilings = map[string]int{
	"internal/apipolicy/rest.go": 543,
	"internal/audit/show.go":     582,
	"internal/config/config.go":  579,
	"internal/proxy/gh.go":       561,
}

func main() {
	log.SetFlags(0)
	problems, err := check(".", ceilings)
	if err != nil {
		log.Fatal(err)
	}
	if len(problems) > 0 {
		log.Fatal(strings.Join(problems, "\n"))
	}
}

// check reports each Go file under root that breaks its limit, and each
// ceiling that no longer fits its file.
func check(root string, ceilings map[string]int) ([]string, error) {
	var problems []string
	seen := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			// Lanes are whole checkouts of their own.
			if rel == ".git" || rel == ".claude/worktrees" || rel == "tmp" {
				return fs.SkipDir
			}
			return nil
		}
		if filepath.Ext(rel) != ".go" {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		n := bytes.Count(b, []byte("\n"))
		ceiling, listed := ceilings[rel]
		seen[rel] = true
		most := limit
		if strings.HasSuffix(rel, "_test.go") || strings.HasPrefix(rel, ".claude/") {
			most = testLimit
		}
		switch {
		case listed && n <= most:
			problems = append(problems, fmt.Sprintf("%s is down to %d lines, within the limit. Remove it from ceilings in tools/filesize", rel, n))
		case listed && n < ceiling-slack:
			problems = append(problems, fmt.Sprintf("%s is down to %d lines. Lower its ceiling in tools/filesize from %d", rel, n, ceiling))
		case listed && n > ceiling:
			problems = append(problems, fmt.Sprintf("%s has %d lines and may not grow past %d. Move one responsibility into a file named for it", rel, n, ceiling))
		case !listed && n > most:
			problems = append(problems, fmt.Sprintf("%s has %d lines, and the limit is %d. Move one responsibility into a file named for it", rel, n, most))
		}
		return nil
	})
	for rel := range ceilings {
		if !seen[rel] {
			problems = append(problems, rel+" is gone. Remove it from ceilings in tools/filesize")
		}
	}
	slices.Sort(problems)
	return problems, err
}
