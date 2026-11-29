package rules

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

const validCustomRules = `
rules:
  - id: "internal-api-key"
    description: "Internal API key format"
    severity: HIGH
    keywords: ["ikey_"]
    pattern: "ikey_[a-zA-Z0-9]{32}"
    secret_group: 0
    entropy: 3.5
`

func writeRulesFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.yml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestParseCustomRulesValid(t *testing.T) {
	rules, err := parseCustomRules([]byte(validCustomRules))
	require.NoError(t, err)
	require.Len(t, rules, 1)

	r := rules[0]
	require.Equal(t, "internal-api-key", r.ID)
	require.Equal(t, "Internal API key format", r.Description)
	require.Equal(t, types.SeverityHigh, r.Severity)
	require.Equal(t, []string{"ikey_"}, r.Keywords)
	require.Equal(t, 0, r.SecretGroup)
	require.NotNil(t, r.Entropy)
	require.InDelta(t, 3.5, *r.Entropy, 0.0001)
	require.True(t, r.Pattern.MatchString(
		"ikey_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6",
	))
}

func TestParseCustomRulesEmptyFileHasNoRules(t *testing.T) {
	rules, err := parseCustomRules([]byte(""))
	require.NoError(t, err)
	require.Empty(t, rules)
}

func TestParseCustomRulesRejectsInvalidRules(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "missing id",
			yaml: `
rules:
  - severity: HIGH
    keywords: ["x"]
    pattern: "x[0-9]+"`,
			wantErr: "id is required",
		},
		{
			name: "unknown severity",
			yaml: `
rules:
  - id: a
    severity: SUPER
    keywords: ["x"]
    pattern: "x[0-9]+"`,
			wantErr: "invalid severity",
		},
		{
			name: "no keywords",
			yaml: `
rules:
  - id: a
    severity: LOW
    pattern: "x[0-9]+"`,
			wantErr: "at least one keyword",
		},
		{
			name: "empty keyword",
			yaml: `
rules:
  - id: a
    severity: LOW
    keywords: [" "]
    pattern: "x[0-9]+"`,
			wantErr: "keywords must not be empty",
		},
		{
			name: "missing pattern",
			yaml: `
rules:
  - id: a
    severity: LOW
    keywords: ["x"]`,
			wantErr: "pattern is required",
		},
		{
			name: "broken regex",
			yaml: `
rules:
  - id: a
    severity: LOW
    keywords: ["x"]
    pattern: "x[0-9"`,
			wantErr: "invalid pattern",
		},
		{
			name: "secret group out of range",
			yaml: `
rules:
  - id: a
    severity: LOW
    keywords: ["x"]
    pattern: "x([0-9]+)"
    secret_group: 2`,
			wantErr: "secret_group 2 does not exist",
		},
		{
			name: "negative entropy",
			yaml: `
rules:
  - id: a
    severity: LOW
    keywords: ["x"]
    pattern: "x[0-9]+"
    entropy: -1`,
			wantErr: "entropy must not be negative",
		},
		{
			name: "duplicate id in file",
			yaml: `
rules:
  - id: a
    severity: LOW
    keywords: ["x"]
    pattern: "x[0-9]+"
  - id: a
    severity: LOW
    keywords: ["y"]
    pattern: "y[0-9]+"`,
			wantErr: "duplicate id",
		},
		{
			name: "unknown field catches typos",
			yaml: `
rules:
  - id: a
    severity: LOW
    keyword: ["x"]
    pattern: "x[0-9]+"`,
			wantErr: "invalid YAML",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseCustomRules([]byte(tt.yaml))
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestLoadCustomRulesMissingFileIsError(t *testing.T) {
	_, err := LoadCustomRules(filepath.Join(t.TempDir(), "nope.yml"))
	require.Error(t, err)
}

func TestRegisterCustomRulesMissingFileIsNoop(t *testing.T) {
	reg := NewRegistry()
	RegisterBuiltins(reg)
	before := reg.Len()

	missing := filepath.Join(t.TempDir(), "nope.yml")
	require.NoError(t, RegisterCustomRules(reg, missing))
	require.Equal(t, before, reg.Len())
}

func TestRegisterCustomRulesAddsRules(t *testing.T) {
	reg := NewRegistry()
	RegisterBuiltins(reg)
	before := reg.Len()

	path := writeRulesFile(t, validCustomRules)
	require.NoError(t, RegisterCustomRules(reg, path))

	require.Equal(t, before+1, reg.Len())
	_, ok := reg.Get("internal-api-key")
	require.True(t, ok)
}

func TestRegisterCustomRulesRejectsBuiltinConflict(t *testing.T) {
	reg := NewRegistry()
	RegisterBuiltins(reg)
	before := reg.Len()

	path := writeRulesFile(t, `
rules:
  - id: "aws-access-key-id"
    severity: HIGH
    keywords: ["AKIA"]
    pattern: "AKIA[0-9A-Z]{16}"`)

	err := RegisterCustomRules(reg, path)
	require.ErrorContains(t, err, `rule "aws-access-key-id" conflicts`)
	require.Equal(t, before, reg.Len(), "nothing registered on conflict")
}
