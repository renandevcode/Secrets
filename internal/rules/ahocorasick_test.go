package rules

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

// linearMatchKeywords is the original implementation, kept as the reference
// for equivalence tests and benchmarks.
func linearMatchKeywords(r *Registry, content string) []*types.Rule {
	lower := strings.ToLower(content)
	var matched []*types.Rule
	for _, rule := range r.rules {
		if r.disabled[rule.ID] {
			continue
		}
		for _, kw := range rule.Keywords {
			if strings.Contains(lower, strings.ToLower(kw)) {
				matched = append(matched, rule)
				break
			}
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		return matched[i].ID < matched[j].ID
	})
	return matched
}

func ids(rules []*types.Rule) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = r.ID
	}
	return out
}

func TestAutomatonFindsOverlappingKeywords(t *testing.T) {
	// The classic example: "he" is a suffix of "she", and "she" contains
	// "he" and is found inside "ushers".
	ac := buildAutomaton([]string{"he", "she", "his", "hers"})
	found := ac.match("ushers")

	require.True(t, found[0], "he")
	require.True(t, found[1], "she")
	require.False(t, found[2], "his")
	require.True(t, found[3], "hers")
}

func TestAutomatonNoMatchAndEmptyInput(t *testing.T) {
	ac := buildAutomaton([]string{"akia", "ghp_"})
	require.Equal(t, []bool{false, false}, ac.match("nothing here"))
	require.Equal(t, []bool{false, false}, ac.match(""))
}

func TestAutomatonEmptyKeywordMatchesEverything(t *testing.T) {
	ac := buildAutomaton([]string{"", "x"})
	require.Equal(t, []bool{true, false}, ac.match("abc"))
}

func TestMatchKeywordsIsCaseInsensitive(t *testing.T) {
	reg := NewRegistry()
	reg.Register(&types.Rule{ID: "r1", Keywords: []string{"AKIA"}})
	got := reg.MatchKeywords("the key is akia123")
	require.Equal(t, []string{"r1"}, ids(got))
}

func TestMatchKeywordsReturnsEachRuleOnce(t *testing.T) {
	reg := NewRegistry()
	reg.Register(&types.Rule{ID: "r1", Keywords: []string{"token", "secret"}})
	got := reg.MatchKeywords("token and secret both appear")
	require.Equal(t, []string{"r1"}, ids(got))
}

func TestMatchKeywordsHonoursDisable(t *testing.T) {
	reg := NewRegistry()
	reg.Register(&types.Rule{ID: "r1", Keywords: []string{"key"}})
	reg.Disable("r1")
	require.Empty(t, reg.MatchKeywords("key"))
}

func TestMatchKeywordsSeesReplacedRule(t *testing.T) {
	reg := NewRegistry()
	reg.Register(&types.Rule{ID: "r1", Keywords: []string{"old"}})
	require.Equal(t, []string{"r1"}, ids(reg.MatchKeywords("old")))

	reg.Replace(&types.Rule{ID: "r1", Keywords: []string{"new"}})
	require.Empty(t, reg.MatchKeywords("old"), "index must be rebuilt")
	require.Equal(t, []string{"r1"}, ids(reg.MatchKeywords("new")))
}

// The automaton must give exactly the results of the original linear scan.
func TestMatchKeywordsEquivalentToLinearScan(t *testing.T) {
	reg := NewRegistry()
	RegisterBuiltins(reg)
	reg.Disable("aws-access-key-id")

	var pool []string
	for _, r := range reg.All() {
		pool = append(pool, r.Keywords...)
	}

	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 300; i++ {
		var b strings.Builder
		for j := 0; j < 1+rng.Intn(20); j++ {
			if rng.Intn(3) == 0 {
				b.WriteString(fmt.Sprintf("noise%d ", rng.Intn(1000)))
			} else {
				b.WriteString(pool[rng.Intn(len(pool))])
				b.WriteByte(' ')
			}
		}
		content := b.String()

		require.Equal(t,
			ids(linearMatchKeywords(reg, content)),
			ids(reg.MatchKeywords(content)),
			"content: %q", content)
	}
}

// Workers call MatchKeywords concurrently while the index is built lazily.
func TestMatchKeywordsIsSafeForConcurrentUse(t *testing.T) {
	reg := NewRegistry()
	RegisterBuiltins(reg)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				reg.MatchKeywords("AKIAIOSFODNN7EXAMPLE ghp_token")
			}
		}()
	}
	wg.Wait()
}

var benchContent = strings.Repeat(
	"config = load(\"app\")\nprint(\"hello world\")\n"+
		"password = \"hunter2hunter2\"\n", 170)

func BenchmarkMatchKeywordsLinear(b *testing.B) {
	reg := NewRegistry()
	RegisterBuiltins(reg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		linearMatchKeywords(reg, benchContent)
	}
}

func BenchmarkMatchKeywords(b *testing.B) {
	reg := NewRegistry()
	RegisterBuiltins(reg)
	reg.MatchKeywords("") // build the index outside the timed loop
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reg.MatchKeywords(benchContent)
	}
}
