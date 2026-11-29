package rules

import (
	"math/rand"
	"testing"
)

// Measures how often IsAlphabetLike mistakes a random key for an alphabet.
// Random keys drawn uniformly from each charset are the worst case for the
// heuristic: they have the entropy of a real secret and no structure. A
// false "alphabet" here means a real secret would go unreported.
func TestAlphabetHeuristicRarelyHidesRandomKeys(t *testing.T) {
	const samples = 20000
	const keyLen = 32

	charsets := map[string]string{
		"hex":          HexCharset,
		"base64":       Base64Charset,
		"alphanumeric": AlphanumericCharset,
	}

	for name, cs := range charsets {
		rng := rand.New(rand.NewSource(42))
		missed := 0
		for i := 0; i < samples; i++ {
			key := make([]byte, keyLen)
			for j := range key {
				key[j] = cs[rng.Intn(len(cs))]
			}
			if IsAlphabetLike(string(key)) {
				missed++
			}
		}

		rate := float64(missed) / samples
		t.Logf("%s: %d/%d random keys classed as alphabets (%.4f%%)",
			name, missed, samples, rate*100)

		// Chance per key is far below 0.1%; a regression past it would mean
		// real secrets are being hidden.
		if rate > 0.001 {
			t.Errorf(
				"%s: %.4f%% of random keys hidden, limit 0.1%%",
				name,
				rate*100,
			)
		}
	}
}
