package gitpolicy

import "github.com/mbriggs/hallpass/internal/gitref"

// FastForward proves u.Old is an ancestor of u.New using the pack's commit
// graph alone. A missing parent is not proof.
func FastForward(objects map[gitref.OID]Object, u RefUpdate) bool {
	pending := []gitref.OID{u.New}
	seen := map[gitref.OID]struct{}{}
	for len(pending) > 0 {
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if id == u.Old {
			return true
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		obj := objects[id]
		if obj.Kind != KindCommit {
			continue
		}
		c, err := ParseCommit(obj.Data)
		if err != nil {
			return false
		}
		pending = append(pending, c.Parents...)
	}
	return false
}
