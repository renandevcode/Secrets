/*
©AngelaMos | 2026
ahocorasick.go

Aho-Corasick automaton for matching many keywords in one pass

Builds a trie from all keywords, adds failure links with a breadth-first walk,
and fills in the transitions so that each input byte costs one table lookup.
The scan therefore takes time proportional to the content length, regardless
of how many keywords there are. Matching is byte-based: callers lowercase
both the keywords and the content first.

Key exports:
  automaton - immutable matcher built by buildAutomaton
  buildAutomaton - constructs the automaton from a list of keywords
  (*automaton).match - returns which keywords occur in the input

Connects to:
  rules/registry.go - builds the automaton lazily and calls match in MatchKeywords
*/

package rules

import "math"

const noState = -1

type automaton struct {
	// next[s][b] is the state reached from s on byte b, with failure
	// transitions already applied (a DFA), so searching never backtracks.
	next [][256]int32
	// out[s] lists the keyword indices that end at state s, including those
	// reached through failure links.
	out [][]int
	// empty lists keyword indices for empty keywords, which occur in every
	// input.
	empty []int
	count int
}

func buildAutomaton(keywords []string) *automaton {
	ac := &automaton{count: len(keywords)}
	ac.next = append(ac.next, emptyRow())
	ac.out = append(ac.out, nil)

	// Phase 1: the trie. Missing edges are marked noState.
	for idx, kw := range keywords {
		if kw == "" {
			ac.empty = append(ac.empty, idx)
			continue
		}
		s := int32(0)
		for i := 0; i < len(kw); i++ {
			b := kw[i]
			if ac.next[s][b] == noState {
				ac.next = append(ac.next, emptyRow())
				ac.out = append(ac.out, nil)
				id := len(ac.next) - 1
				if id > math.MaxInt32 {
					panic("aho-corasick: too many states")
				}
				ac.next[s][b] = int32(
					id,
				) //nolint:gosec // bounded by the check above
			}
			s = ac.next[s][b]
		}
		ac.out[s] = append(ac.out[s], idx)
	}

	// Phase 2: failure links and full transitions, breadth first so that a
	// state's failure target is always finished before the state itself.
	fail := make([]int32, len(ac.next))
	queue := make([]int32, 0, len(ac.next))
	for b := 0; b < 256; b++ {
		child := ac.next[0][b]
		if child == noState {
			ac.next[0][b] = 0
			continue
		}
		fail[child] = 0
		queue = append(queue, child)
	}

	for head := 0; head < len(queue); head++ {
		u := queue[head]
		for b := 0; b < 256; b++ {
			v := ac.next[u][b]
			if v == noState {
				ac.next[u][b] = ac.next[fail[u]][b]
				continue
			}
			fail[v] = ac.next[fail[u]][b]
			ac.out[v] = append(ac.out[v], ac.out[fail[v]]...)
			queue = append(queue, v)
		}
	}

	return ac
}

func emptyRow() [256]int32 {
	var row [256]int32
	for i := range row {
		row[i] = noState
	}
	return row
}

// match reports, for each keyword index, whether it occurs in input.
func (ac *automaton) match(input string) []bool {
	found := make([]bool, ac.count)
	for _, idx := range ac.empty {
		found[idx] = true
	}

	s := int32(0)
	for i := 0; i < len(input); i++ {
		s = ac.next[s][input[i]]
		for _, idx := range ac.out[s] {
			found[idx] = true
		}
	}
	return found
}
