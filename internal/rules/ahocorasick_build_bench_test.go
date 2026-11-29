package rules

import "testing"

// Cost of building the index, paid once per run (and again after rule
// changes). Compare it with the per-file cost to see when it pays off.
func BenchmarkBuildKeywordIndex(b *testing.B) {
	reg := NewRegistry()
	RegisterBuiltins(reg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reg.Replace(reg.rules["aws-access-key-id"]) // invalidate the index
		reg.MatchKeywords("")
	}
}

// A small file: the automaton is still O(length), but the linear scan is
// cheap here too, so this shows the fixed per-call overhead.
func BenchmarkMatchKeywordsSmallFile(b *testing.B) {
	reg := NewRegistry()
	RegisterBuiltins(reg)
	reg.MatchKeywords("")
	small := "x = 1\ny = 2\n"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reg.MatchKeywords(small)
	}
}

func BenchmarkMatchKeywordsSmallFileLinear(b *testing.B) {
	reg := NewRegistry()
	RegisterBuiltins(reg)
	small := "x = 1\ny = 2\n"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		linearMatchKeywords(reg, small)
	}
}
