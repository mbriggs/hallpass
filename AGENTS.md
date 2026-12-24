# hallpass

Work in a lane: read `.claude/skills/worktree/SKILL.md` before the first edit.

## File size

`make lint` caps a Go file at 500 lines, or 1,000 for tests. `gate.go` had
reached 1,142 and `graphql.go` 951, each a few lines at a time.

- Before adding to a file, check whether the new code is a second
  responsibility. If it is, start a file named for it, like `dial.go` or
  `refs.go`, in the same package. Keep a check and the cleanup that depends on
  it in one file.
- When lint says a file is too long, move a whole responsibility out. Don't
  raise a ceiling in `tools/filesize`, and don't make a `helpers.go` or
  `utils.go`.
- Commit a move by itself, with no other change in it.

## New blocks

Before refusing something new, name the harm an agent could do with it. If
there isn't one, leave it allowed. Put the harm in the comment beside the rule.
