package sshgate

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mbriggs/hallpass/internal/gitref"
)

// Ledger records, for each branch this machine's agents created, the commit
// an agent last pushed to it. Agents may update, force-push, or delete such a
// branch only while it still points at that commit. GitHub applies a ref
// update only if the ref still has the old commit the push names, so a branch
// the user deleted and made again, or pushed to, no longer matches and is
// the user's again.
//
// It's an append-only file in the state dir, one line per change, where the
// last line for a branch wins. Lines are written only after GitHub confirms
// the push.
type Ledger struct {
	path string
	mu   sync.Mutex
	tips map[string]gitref.OID
}

type ledgerEntry struct {
	Repo   string `json:"repo"`
	Branch string `json:"branch"`
	// Tip is the commit agents may update from. Lines written before tips
	// were recorded have none, and match no push.
	Tip     string    `json:"tip,omitempty"`
	Deleted bool      `json:"deleted,omitempty"`
	Time    time.Time `json:"time"`
	Procs   string    `json:"procs,omitempty"`
}

func ledgerKey(repo gitref.Repo, branch string) string {
	return repo.Key() + "\x00" + branch
}

// maxLedgerLine bounds one line in branches.jsonl. Longer lines are corrupt
// and skipped so replay continues past them.
const maxLedgerLine = 1 << 20

// OpenLedger reads the ledger at path. A missing or corrupt file starts
// empty, which only means agents can't update branches they made before.
func OpenLedger(path string) *Ledger {
	l := &Ledger{path: path, tips: map[string]gitref.OID{}}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return l
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 64<<10)
	for {
		line, err := readLedgerLine(br)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			break
		}
		if len(line) == 0 {
			continue
		}
		var e ledgerEntry
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		r, err := gitref.ParseRepo(e.Repo)
		if err != nil {
			continue
		}
		if e.Deleted {
			delete(l.tips, ledgerKey(r, e.Branch))
		} else {
			var tip gitref.OID
			if e.Tip != "" {
				if parsed, err := gitref.ParseOID(e.Tip); err == nil {
					tip = parsed
				}
			}
			l.tips[ledgerKey(r, e.Branch)] = tip
		}
	}
	return l
}

// readLedgerLine reads one newline-terminated line, returning nil for a line
// longer than maxLedgerLine after draining the rest of it.
func readLedgerLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	over := false
	for {
		frag, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if !over {
				if len(line)+len(frag) > maxLedgerLine {
					over, line = true, nil
				} else {
					line = append(line, frag...)
				}
			}
			continue
		}
		if err != nil && (!errors.Is(err, io.EOF) || len(frag) == 0 && len(line) == 0) {
			return nil, err
		}
		if over || len(line)+len(frag) > maxLedgerLine {
			return nil, nil
		}
		return append(line, frag...), nil
	}
}

// Tip returns the commit agents may update branch from, or gitref.ZeroOID when
// agents may not update it.
func (l *Ledger) Tip(repo gitref.Repo, branch string) gitref.OID {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tips[ledgerKey(repo, branch)]
}

// Record sets the commit agents may update branch from. A zero tip removes the
// branch, after agents delete it. Record returns an error when the line
// couldn't be saved; the broker logs it, and after a restart the ledger has
// the branch's previous tip, which then matches no push.
func (l *Ledger) Record(repo gitref.Repo, branch string, tip gitref.OID, procs string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := ledgerKey(repo, branch)
	if old, ok := l.tips[key]; ok && old == tip || !ok && tip.IsZero() {
		return nil
	}
	e := ledgerEntry{Repo: repo.String(), Branch: branch, Time: time.Now().UTC(), Procs: procs}
	if tip.IsZero() {
		delete(l.tips, key)
		e.Deleted = true
	} else {
		l.tips[key] = tip
		e.Tip = tip.String()
	}
	if l.path == "" {
		return nil
	}
	b, _ := json.Marshal(e)
	// ledger add writes as root into the broker user's state dir, so a
	// symlink planted there must not redirect the write.
	f, err := os.OpenFile(l.path, os.O_RDWR|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := flockFile(f, syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = flockFile(f, syscall.LOCK_UN) }()
	line := make([]byte, 0, len(b)+2)
	if needsLeadingNewline(f) {
		line = append(line, '\n')
	}
	line = append(line, b...)
	line = append(line, '\n')
	if _, err := f.Write(line); err != nil {
		return err
	}
	return f.Sync()
}

// flockFile serializes tail inspection and appends across processes (the
// running broker and sudo hallpass ledger add).
func flockFile(f *os.File, how int) error {
	for {
		err := syscall.Flock(int(f.Fd()), how)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

// needsLeadingNewline reports whether f ends with a non-newline byte, such as
// a torn line left behind by a short write on ENOSPC.
func needsLeadingNewline(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return false
	}
	var last [1]byte
	n, err := f.ReadAt(last[:], fi.Size()-1)
	return err == nil && n == 1 && last[0] != '\n'
}

// Branches maps each of the ledger's branches for repo to its tip.
func (l *Ledger) Branches(repo gitref.Repo) map[string]gitref.OID {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]gitref.OID{}
	prefix := repo.Key() + "\x00"
	for k, tip := range l.tips {
		if b, ok := strings.CutPrefix(k, prefix); ok {
			out[b] = tip
		}
	}
	return out
}
