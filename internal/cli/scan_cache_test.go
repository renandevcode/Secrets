package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/internal/cache"
)

func TestScanCacheLifecycle(t *testing.T) {
	resetScanFlags(t)
	t.Cleanup(func() { noCache = false })

	dir := t.TempDir()
	cacheFile := filepath.Join(dir, cache.DefaultDir, cache.DefaultFile)
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "clean.txt"), []byte("hello world\n"), 0o600))
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "secret.txt"),
		[]byte("see AKIAIOSFODNN7EXAMPLE here\n"), 0o600))

	// Run 1: the secret is found. The clean file is cached, the secret is not.
	rootCmd.SetArgs([]string{"scan", "--exit-code", dir})
	require.ErrorIs(t, run(), errFindings)

	data, err := os.ReadFile(cacheFile)
	require.NoError(t, err)
	require.Contains(t, string(data), "clean.txt")
	require.NotContains(t, string(data), "secret.txt")

	// Run 2: the secret is still there, so it must still be reported.
	rootCmd.SetArgs([]string{"scan", "--exit-code", dir})
	require.ErrorIs(t, run(), errFindings)

	// Remove the secret: the scan is clean and the cache now lists it too.
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "secret.txt"), []byte("nothing\n"), 0o600))
	rootCmd.SetArgs([]string{"scan", "--exit-code", dir})
	require.NoError(t, run())

	data, err = os.ReadFile(cacheFile)
	require.NoError(t, err)
	require.Contains(t, string(data), "secret.txt")
}

func TestNoCacheFlagDoesNotWriteCache(t *testing.T) {
	resetScanFlags(t)
	t.Cleanup(func() { noCache = false })

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "clean.txt"), []byte("hello\n"), 0o600))

	rootCmd.SetArgs([]string{"scan", "--no-cache", dir})
	require.NoError(t, run())

	_, err := os.Stat(filepath.Join(dir, cache.DefaultDir))
	require.True(t, os.IsNotExist(err), "no cache dir with --no-cache")
}
