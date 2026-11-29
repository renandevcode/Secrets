/*
©AngelaMos | 2026
custom.go

User-defined detection rules loaded from a YAML file

Parses a rules file (default .portia/rules.yml) into types.Rule values and
registers them next to the built-in rules. Every rule is validated before it
is registered: the ID must be unique, the severity must be known, the regex
must compile, secret_group must exist in the pattern, and at least one
keyword is required (a rule without keywords would run its regex on every
chunk). Unknown YAML fields are rejected so typos do not silently disable
a check.

Key exports:
  LoadCustomRules - parses and validates a rules file, returns the rules
  RegisterCustomRules - loads a rules file and registers its rules in a Registry

Connects to:
  rules/registry.go - RegisterCustomRules adds rules to the Registry
  cli/scan.go - calls RegisterCustomRules after the built-in rules
  cli/git.go - calls RegisterCustomRules after the built-in rules
*/

package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

type customRuleFile struct {
	Rules []customRuleSpec `yaml:"rules"`
}

type customRuleSpec struct {
	ID          string   `yaml:"id"`
	Description string   `yaml:"description"`
	Severity    string   `yaml:"severity"`
	Keywords    []string `yaml:"keywords"`
	Pattern     string   `yaml:"pattern"`
	SecretGroup int      `yaml:"secret_group"`
	Entropy     *float64 `yaml:"entropy"`
}

// LoadCustomRules reads and validates the rules file at path. A missing file
// is an error here; use RegisterCustomRules when a missing file is allowed.
func LoadCustomRules(path string) ([]*types.Rule, error) {
	// The path is the user's own rules file, chosen by them on purpose.
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	loaded, err := parseCustomRules(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return loaded, nil
}

// RegisterCustomRules loads the rules file at path and registers its rules in
// reg. A missing file means "no custom rules" and is not an error. A rule
// whose ID is already registered (built-in or earlier custom rule) is an
// error, and nothing is registered in that case.
func RegisterCustomRules(reg *Registry, path string) error {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}

	loaded, err := LoadCustomRules(path)
	if err != nil {
		return err
	}

	for _, rule := range loaded {
		if _, exists := reg.rules[rule.ID]; exists {
			return fmt.Errorf(
				"%s: rule %q conflicts with an existing rule",
				path, rule.ID,
			)
		}
	}

	for _, rule := range loaded {
		reg.Register(rule)
	}
	return nil
}

func parseCustomRules(data []byte) ([]*types.Rule, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var file customRuleFile
	if err := dec.Decode(&file); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}

	seen := make(map[string]bool, len(file.Rules))
	result := make([]*types.Rule, 0, len(file.Rules))
	for i, spec := range file.Rules {
		rule, err := spec.toRule()
		if err != nil {
			return nil, fmt.Errorf("rule #%d: %w", i+1, err)
		}
		if seen[rule.ID] {
			return nil, fmt.Errorf(
				"rule #%d: duplicate id %q in file", i+1, rule.ID,
			)
		}
		seen[rule.ID] = true
		result = append(result, rule)
	}
	return result, nil
}

func (s customRuleSpec) toRule() (*types.Rule, error) {
	id := strings.TrimSpace(s.ID)
	if id == "" {
		return nil, errors.New("id is required")
	}

	severity, err := parseCustomSeverity(s.Severity)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", id, err)
	}

	if len(s.Keywords) == 0 {
		return nil, fmt.Errorf(
			"%s: at least one keyword is required "+
				"(without keywords the pattern runs on every chunk)",
			id,
		)
	}
	for _, kw := range s.Keywords {
		if strings.TrimSpace(kw) == "" {
			return nil, fmt.Errorf("%s: keywords must not be empty", id)
		}
	}

	if s.Pattern == "" {
		return nil, fmt.Errorf("%s: pattern is required", id)
	}
	re, err := regexp.Compile(s.Pattern)
	if err != nil {
		return nil, fmt.Errorf("%s: invalid pattern: %w", id, err)
	}

	if s.SecretGroup < 0 || s.SecretGroup > re.NumSubexp() {
		return nil, fmt.Errorf(
			"%s: secret_group %d does not exist in pattern "+
				"(it has %d groups)",
			id, s.SecretGroup, re.NumSubexp(),
		)
	}

	if s.Entropy != nil && *s.Entropy < 0 {
		return nil, fmt.Errorf("%s: entropy must not be negative", id)
	}

	description := strings.TrimSpace(s.Description)
	if description == "" {
		description = id
	}

	return &types.Rule{
		ID:          id,
		Description: description,
		Severity:    severity,
		Keywords:    s.Keywords,
		Pattern:     re,
		SecretGroup: s.SecretGroup,
		Entropy:     s.Entropy,
		SecretType:  types.SecretTypeAPIKey,
	}, nil
}

// parseCustomSeverity is strict, unlike types.ParseSeverity, which silently
// maps unknown values to LOW.
func parseCustomSeverity(s string) (types.Severity, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return types.SeverityCritical, nil
	case "HIGH":
		return types.SeverityHigh, nil
	case "MEDIUM":
		return types.SeverityMedium, nil
	case "LOW":
		return types.SeverityLow, nil
	default:
		return 0, fmt.Errorf(
			"invalid severity %q (use CRITICAL, HIGH, MEDIUM or LOW)", s,
		)
	}
}
