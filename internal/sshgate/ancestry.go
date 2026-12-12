package sshgate

import "github.com/mbriggs/hallpass/internal/policy"

// Prove ancestry using the pack alone. A missing parent is not proof.
func fastForward(objects map[string]policy.Object, u policy.RefUpdate) bool {
	pending := []string{u.New}
	seen := map[string]bool{}
	for len(pending) > 0 {
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if id == u.Old {
			return true
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		obj := objects[id]
		if obj.Type != "commit" {
			continue
		}
		c, err := policy.ParseCommit(obj.Data)
		if err != nil {
			return false
		}
		pending = append(pending, c.Parents...)
	}
	return false
}
