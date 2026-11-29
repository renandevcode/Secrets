package source

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/internal/cache"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

func chunkFiles(chunks []types.Chunk) map[string]bool {
	files := make(map[string]bool)
	for _, c := range chunks {
		files[c.FilePath] = true
	}
	return files
}

func TestCleanFileProducesNoChunksWhenCached(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "clean.txt"), []byte("hello\n"), 0o600))
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "other.txt"), []byte("world\n"), 0o600))

	cachePath := filepath.Join(dir, cache.DefaultDir, cache.DefaultFile)

	// First run: nothing cached, both files are scanned.
	first, err := cache.Load(cachePath, "fp")
	require.NoError(t, err)
	d := NewDirectory(dir, 0, nil)
	d.Cache = first
	require.Contains(t, chunkFiles(collectChunks(t, d)), "clean.txt")

	// Both came back clean, so both are stored.
	first.Commit(nil)
	require.NoError(t, first.Save())

	// Second run: unchanged files are skipped.
	second, err := cache.Load(cachePath, "fp")
	require.NoError(t, err)
	d = NewDirectory(dir, 0, nil)
	d.Cache = second
	files := chunkFiles(collectChunks(t, d))
	require.Empty(t, files, "cached clean files must not be chunked")
}

func TestCacheDirectoryIsNeverScanned(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, cache.DefaultDir)
	require.NoError(t, os.MkdirAll(cacheDir, 0o750))
	require.NoError(t, os.WriteFile(
		filepath.Join(cacheDir, cache.DefaultFile), []byte("{}"), 0o600))

	files := chunkFiles(collectChunks(t, NewDirectory(dir, 0, nil)))
	require.Empty(t, files)
}

// Regression: scanning a single file reported its path as "." instead of its
// name.
func TestSingleFileRootReportsFileName(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.py")
	require.NoError(t, os.WriteFile(file, []byte("aws = 1\n"), 0o600))

	chunks := collectChunks(t, NewDirectory(file, 0, nil))
	require.NotEmpty(t, chunks)
	require.Equal(t, "config.py", chunks[0].FilePath)
}
