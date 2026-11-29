package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/internal/config"
	"github.com/CarterPerez-dev/portia/internal/engine"
	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/internal/source"
)

const allowlistLeak = "see AKIAIOSFODNN7EXAMPLE here\n"

// scanWithAllowlist runs the pipeline over dir with the given allowlist and
// returns the file paths of the findings.
func scanWithAllowlist(
	t *testing.T,
	dir string,
	al config.AllowlistConfig,
) []string {
	t.Helper()
	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)
	require.NoError(t, applyAllowlist(reg, al))

	res, err := engine.NewPipeline(reg).Run(
		context.Background(), source.NewDirectory(dir, 0, nil))
	require.NoError(t, err)

	var files []string
	for _, f := range res.Findings {
		files = append(files, f.FilePath)
	}
	return files
}

func TestAllowlistPathSuppressesOnlyThatPath(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "ignored"), 0o750))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "kept"), 0o750))
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "ignored", "a.txt"), []byte(allowlistLeak), 0o600))
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "kept", "b.txt"), []byte(allowlistLeak), 0o600))

	files := scanWithAllowlist(t, dir, config.AllowlistConfig{
		Paths: []string{"ignored/"},
	})
	require.Equal(t, []string{"kept/b.txt"}, files)
}

func TestAllowlistEntriesAreLiteralNotRegex(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "axb"), 0o750))
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "axb", "leak.txt"), []byte(allowlistLeak), 0o600))

	// "a.b" must not match "axb": the dot is literal.
	files := scanWithAllowlist(t, dir, config.AllowlistConfig{
		Paths: []string{"a.b"},
	})
	require.Equal(t, []string{"axb/leak.txt"}, files)
}

func TestAllowlistValueSuppressesMatchingSecret(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "a.txt"), []byte(allowlistLeak), 0o600))

	files := scanWithAllowlist(t, dir, config.AllowlistConfig{
		Values: []string{"AKIAIOSFODNN7EXAMPLE"},
	})
	require.Empty(t, files)
}

func TestAllowlistRejectsEmptyEntries(t *testing.T) {
	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)

	err := applyAllowlist(reg, config.AllowlistConfig{Paths: []string{""}})
	require.ErrorContains(t, err, "must not be empty")

	err = applyAllowlist(reg, config.AllowlistConfig{Values: []string{"  "}})
	require.ErrorContains(t, err, "must not be empty")
}

func TestAllowlistDoesNotMutateSharedBuiltins(t *testing.T) {
	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)
	original, ok := reg.Get("aws-access-key-id")
	require.True(t, ok)

	require.NoError(t, applyAllowlist(reg, config.AllowlistConfig{
		Paths: []string{"ignored/"},
	}))

	require.Empty(t, original.Allowlist.Paths,
		"the shared builtin rule must keep its original allowlist")
	updated, _ := reg.Get("aws-access-key-id")
	require.Len(t, updated.Allowlist.Paths, 1)
}

// Regression: the high-entropy detector has no named rule, so the allowlist
// must reach it through the registry, not only through each rule.
func TestAllowlistAppliesToHighEntropyFindings(t *testing.T) {
	const line = `session_key = "kR9mPx7LqW2zVb4NsT8yHc6JdF3gAe1Y"` + "\n"
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "ignored"), 0o750))
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "ignored", "a.txt"), []byte(line), 0o600))
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "b.txt"), []byte(line), 0o600))

	files := scanWithAllowlist(t, dir, config.AllowlistConfig{
		Paths: []string{"ignored/"},
	})
	require.Equal(t, []string{"b.txt"}, files)
}
