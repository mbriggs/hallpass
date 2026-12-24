package op

import "testing"

// A switch with no harm behind it only gets in the agent's way, so each
// operation says what it guards against.
func TestEveryOperationNamesItsHarm(t *testing.T) {
	for _, info := range All {
		if len(info.Harm) < 20 {
			t.Errorf("%s doesn't say what harm an agent could do with it", info.Op)
		}
	}
}
