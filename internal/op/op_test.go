package op

import "testing"

func TestSetBitset(t *testing.T) {
	def := Defaults()
	for _, info := range All {
		if def.Has(info.Op) != info.On {
			t.Errorf("Defaults().Has(%q) = %v, want %v", info.Op, def.Has(info.Op), info.On)
		}
	}
	// Value semantics: With and Without do not mutate the original Set.
	withMerge := def.With(PRMerge)
	if def.Has(PRMerge) || !withMerge.Has(PRMerge) {
		t.Fatalf("With mutated original or failed to set bit")
	}
	withoutComment := withMerge.Without(Comment)
	if !withMerge.Has(Comment) || withoutComment.Has(Comment) {
		t.Fatalf("Without mutated original or failed to clear bit")
	}
	// Unknown ops are never present, even with all bits set.
	if (^Set(0)).Has(Op("nope")) || Of(Op("nope")).Has(Op("nope")) {
		t.Fatal("unknown operation matched")
	}
}
