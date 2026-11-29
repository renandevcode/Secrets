package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

const customRuleYAML = `
rules:
  - id: "internal-api-key"
    severity: HIGH
    keywords: ["ikey_"]
    pattern: "ikey_[a-zA-Z0-9]{32}"
`

// Chdir into a temp project so .portia/rules.yml and the scanned files are
// both relative to it.
func setupCustomRuleProject(t *testing.T, rulesYAML, content string) {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)

	require.NoError(t, os.MkdirAll(".portia", 0o755))
	if rulesYAML != "" {
		require.NoError(t, os.WriteFile(
			filepath.Join(".portia", "rules.yml"), []byte(rulesYAML), 0o600,
		))
	}
	require.NoError(t, os.WriteFile("app.txt", []byte(content), 0o600))
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		exitCode = false
		for _, sub := range rootCmd.Commands() {
			sub.SetContext(context.Background())
		}
	})
}

func TestCustomRuleIsUsedByScan(t *testing.T) {
	// Plain text, no "key =" assignment: builtin rules do not flag it.
	setupCustomRuleProject(t, customRuleYAML,
		"see ikey_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6 here\n")
	rootCmd.SetArgs([]string{"scan", "--exit-code", "."})

	// Builtins do not flag this value (verified by hand), so a findings
	// result means the custom rule matched.
	require.ErrorIs(t, run(), errFindings)
}

func TestMissingRulesFileIsIgnored(t *testing.T) {
	setupCustomRuleProject(t, "", "nothing to see here\n")
	rootCmd.SetArgs([]string{"scan", "--exit-code", "."})

	require.NoError(t, run())
}

func TestInvalidRulesFileFailsScan(t *testing.T) {
	setupCustomRuleProject(t, "rules:\n  - id: x\n    severity: NOPE\n", "x\n")
	rootCmd.SetArgs([]string{"scan", "."})

	err := run()
	require.ErrorContains(t, err, "invalid severity")
}
