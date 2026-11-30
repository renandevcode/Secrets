/*
©AngelaMos | 2026
registry.go

Rule registry with keyword-based pre-filtering and global allowlists

Stores detection rules by ID and provides MatchKeywords to narrow candidate
rules before running regex patterns against each line. Also holds
GlobalPathAllowlist and GlobalValueAllowlist: compile-time allowlists that
skip known-safe paths (lock files, vendor dirs, binary extensions) and
known placeholder values (template vars, null strings, repeated characters).

Key exports:
  Registry - rule store with Register, Get, All, Disable, MatchKeywords, Len methods
  GlobalPathAllowlist - compiled regexps for auto-excluded directories and file types
  GlobalValueAllowlist - compiled regexps for placeholder and template patterns

Connects to:
  rules/builtin.go - calls Register() to load all built-in rules
  engine/detector.go - calls MatchKeywords() and reads entropy charset constants
  engine/filter.go - reads GlobalPathAllowlist and GlobalValueAllowlist
  cli/scan.go - constructs a Registry and calls RegisterBuiltins
  cli/git.go - constructs a Registry and calls RegisterBuiltins
  cli/config.go - constructs a Registry to list available rules
*/

package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

type Registry struct {
	rules    map[string]*types.Rule
	disabled map[string]bool

	// index is the keyword automaton. It is built on first use and dropped
	// whenever rules change. Workers read it concurrently, so it is stored
	// atomically and built under buildMu.
	index   atomic.Pointer[keywordIndex]
	buildMu sync.Mutex

	// allowlist applies to every finding, including those that do not come
	// from a named rule (the high-entropy detector).
	allowlist types.Allowlist
}

// SetAllowlist sets the allowlist applied to all findings.
func (r *Registry) SetAllowlist(al types.Allowlist) {
	r.allowlist = al
}

// Allowlist returns the allowlist applied to all findings.
func (r *Registry) Allowlist() types.Allowlist {
	return r.allowlist
}

// keywordIndex maps each distinct lowercase keyword to the rules that use it.
type keywordIndex struct {
	auto           *automaton
	rulesByKeyword [][]*types.Rule
}

func NewRegistry() *Registry {
	return &Registry{
		rules:    make(map[string]*types.Rule),
		disabled: make(map[string]bool),
	}
}

func (r *Registry) Register(rule *types.Rule) {
	if _, exists := r.rules[rule.ID]; exists {
		panic(fmt.Sprintf(
			"duplicate rule ID: %s", rule.ID,
		))
	}
	r.rules[rule.ID] = rule
	r.index.Store(nil)
}

func (r *Registry) Get(
	id string,
) (*types.Rule, bool) {
	rule, ok := r.rules[id]
	if !ok || r.disabled[id] {
		return nil, false
	}
	return rule, true
}

func (r *Registry) All() []*types.Rule {
	result := make([]*types.Rule, 0, len(r.rules))
	for _, rule := range r.rules {
		if !r.disabled[rule.ID] {
			result = append(result, rule)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].ID < result[j].ID
	})
	return result
}

func (r *Registry) Disable(ids ...string) {
	for _, id := range ids {
		r.disabled[id] = true
	}
}

// MatchKeywords returns the enabled rules that have at least one keyword in
// content, sorted by ID. One pass over the content finds all keywords.
func (r *Registry) MatchKeywords(
	content string,
) []*types.Rule {
	ix := r.keywordIndex()
	hit := ix.auto.match(strings.ToLower(content))

	seen := make(map[string]bool)
	var matched []*types.Rule
	for kwIdx, found := range hit {
		if !found {
			continue
		}
		for _, rule := range ix.rulesByKeyword[kwIdx] {
			if r.disabled[rule.ID] || seen[rule.ID] {
				continue
			}
			seen[rule.ID] = true
			matched = append(matched, rule)
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		return matched[i].ID < matched[j].ID
	})
	return matched
}

// keywordIndex returns the current index, building it if rules changed.
func (r *Registry) keywordIndex() *keywordIndex {
	if ix := r.index.Load(); ix != nil {
		return ix
	}

	r.buildMu.Lock()
	defer r.buildMu.Unlock()
	if ix := r.index.Load(); ix != nil {
		return ix
	}

	position := make(map[string]int)
	var keywords []string
	var rulesByKeyword [][]*types.Rule
	for _, rule := range r.rules {
		for _, kw := range rule.Keywords {
			lower := strings.ToLower(kw)
			pos, ok := position[lower]
			if !ok {
				pos = len(keywords)
				position[lower] = pos
				keywords = append(keywords, lower)
				rulesByKeyword = append(rulesByKeyword, nil)
			}
			rulesByKeyword[pos] = append(rulesByKeyword[pos], rule)
		}
	}

	ix := &keywordIndex{
		auto:           buildAutomaton(keywords),
		rulesByKeyword: rulesByKeyword,
	}
	r.index.Store(ix)
	return ix
}

func (r *Registry) Len() int {
	count := 0
	for id := range r.rules {
		if !r.disabled[id] {
			count++
		}
	}
	return count
}

func (r *Registry) Replace(rule *types.Rule) {
	r.rules[rule.ID] = rule
	r.index.Store(nil)
}

var GlobalPathAllowlist = []*regexp.Regexp{
	regexp.MustCompile(
		`go\.(?:mod|sum|work(?:\.sum)?)$`,
	),
	regexp.MustCompile(
		`(?:^|/)(?:package-lock\.json|pnpm-lock\.yaml|` +
			`yarn\.lock|npm-shrinkwrap\.json|deno\.lock|` +
			`Cargo\.lock|composer\.lock|Gemfile\.lock|` +
			`poetry\.lock|Pipfile\.lock|mix\.lock|` +
			`pubspec\.lock|Podfile\.lock|flake\.lock|` +
			`bun\.lockb)$`,
	),
	regexp.MustCompile(`(?:^|/)node_modules/`),
	regexp.MustCompile(`(?:^|/)vendor/`),
	regexp.MustCompile(`(?:^|/)\.git/`),
	regexp.MustCompile(`(?:^|/)\.svn/`),
	regexp.MustCompile(`(?:^|/)\.hg/`),
	regexp.MustCompile(
		`(?:^|/)(?:__pycache__|\.venv|venv|\.tox|` +
			`\.mypy_cache|\.pytest_cache|\.ruff_cache|` +
			`\.eggs|.*\.egg-info)/`,
	),
	regexp.MustCompile(
		`(?:^|/)(?:\.next|\.nuxt|\.svelte-kit|` +
			`\.terraform|\.gradle|\.mvn|\.bundle|` +
			`Pods|coverage|\.nyc_output)/`,
	),
	regexp.MustCompile(
		`(?:^|/)(?:target|build|dist|out)/`,
	),
	regexp.MustCompile(
		`\.min\.(?:js|css)(?:\.map)?$`,
	),
	regexp.MustCompile(
		`\.(?:png|jpg|jpeg|gif|ico|svg|woff2?|ttf|eot|otf|` +
			`mp[34]|avi|mkv|mov|zip|tar|gz|rar|7z|pdf|exe|` +
			`dll|so|dylib)$`,
	),
	regexp.MustCompile(`dist-info/`),
}

var GlobalValueAllowlist = []*regexp.Regexp{
	regexp.MustCompile(
		`(?i)^(?:example|test|dummy|fake|placeholder|` +
			`sample|your[-_]?(?:api[-_]?key|token|` +
			`secret|password))`,
	),
	regexp.MustCompile(`^x{4,}$`),
	regexp.MustCompile(`^\*{4,}$`),
	regexp.MustCompile(`^\$\{.+\}$`),
	regexp.MustCompile(`^\{\{.+\}\}$`),
	regexp.MustCompile(`^<[A-Z_]{2,}>$`),
	regexp.MustCompile(`^0{8,}$`),
	regexp.MustCompile(
		`^(?:1{8,}|2{8,}|3{8,}|4{8,}|5{8,}|6{8,}|7{8,}|8{8,}|9{8,})$`,
	),
	regexp.MustCompile(
		`(?i)^(?:none|null|nil|undefined|true|false|` +
			`TODO|FIXME|CHANGEME|INSERT|REPLACE|` +
			`REDACTED|N/A|TBD|REMOVED|MASKED|` +
			`changeit|s3cr3t|p@ssw0rd|admin123)$`,
	),
	regexp.MustCompile(
		`(?i)^(?:dGVzdA==|cGFzc3dvcmQ=|YWRtaW4=)$`,
	),
	regexp.MustCompile(
		`(?i)^(?:PUT_YOUR_|ENTER_YOUR_|ADD_YOUR_)`,
	),
}

// Fingerprint summarizes the enabled rules (ID, pattern, keywords, severity,
// secret group and entropy threshold). It changes whenever a rule changes,
// which invalidates the scan cache.
func (r *Registry) Fingerprint() string {
	h := sha256.New()
	for _, rule := range r.All() {
		entropy := ""
		if rule.Entropy != nil {
			entropy = fmt.Sprintf("%g", *rule.Entropy)
		}
		line := fmt.Sprintf("%s|%s|%s|%d|%d|%s\n",
			rule.ID, rule.Pattern.String(),
			strings.Join(rule.Keywords, ","),
			rule.Severity, rule.SecretGroup, entropy,
		)
		h.Write([]byte(line))
		writeAllowlist(h, rule.Allowlist)
	}
	// The global allowlist (from config) also changes which findings survive,
	// so it must be part of the fingerprint or a cached scan goes stale.
	writeAllowlist(h, r.allowlist)
	return hex.EncodeToString(h.Sum(nil))
}

// writeAllowlist feeds every allowlist entry into the hash.
func writeAllowlist(h hash.Hash, al types.Allowlist) {
	for _, p := range al.Paths {
		h.Write([]byte("path|" + p.String() + "\n"))
	}
	for _, v := range al.Values {
		h.Write([]byte("value|" + v.String() + "\n"))
	}
	for _, sw := range al.Stopwords {
		h.Write([]byte("stopword|" + sw + "\n"))
	}
}
