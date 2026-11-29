package cache

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func cachePath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), DefaultDir, DefaultFile)
}

func mustLoad(t *testing.T, path, fingerprint string) *ScanCache {
	t.Helper()
	c, err := Load(path, fingerprint)
	require.NoError(t, err)
	return c
}

func TestFirstRunEverythingChanged(t *testing.T) {
	c, err := Load(cachePath(t), "fp")
	require.NoError(t, err)
	require.True(t, c.IsChanged("a.txt", []byte("hello")))
}

func TestCleanFileSkippedOnNextRun(t *testing.T) {
	path := cachePath(t)
	c := mustLoad(t, path, "fp")
	c.IsChanged("a.txt", []byte("hello"))
	c.Commit(nil)
	require.NoError(t, c.Save())

	again, err := Load(path, "fp")
	require.NoError(t, err)
	require.False(t, again.IsChanged("a.txt", []byte("hello")))
}

func TestChangedContentIsScannedAgain(t *testing.T) {
	path := cachePath(t)
	c := mustLoad(t, path, "fp")
	c.IsChanged("a.txt", []byte("hello"))
	c.Commit(nil)
	require.NoError(t, c.Save())

	again := mustLoad(t, path, "fp")
	require.True(t, again.IsChanged("a.txt", []byte("hello world")))
}

func TestFileWithFindingsIsNotStored(t *testing.T) {
	path := cachePath(t)
	c := mustLoad(t, path, "fp")
	c.IsChanged("secret.txt", []byte("AKIA..."))
	c.IsChanged("clean.txt", []byte("ok"))
	c.Commit(map[string]bool{"secret.txt": true})
	require.NoError(t, c.Save())

	again := mustLoad(t, path, "fp")
	require.True(t, again.IsChanged("secret.txt", []byte("AKIA...")),
		"a file with findings must always be rescanned")
	require.False(t, again.IsChanged("clean.txt", []byte("ok")))
}

func TestDeletedFilesArePruned(t *testing.T) {
	path := cachePath(t)
	c := mustLoad(t, path, "fp")
	c.IsChanged("gone.txt", []byte("x"))
	c.Commit(nil)
	require.NoError(t, c.Save())

	// Next run does not see gone.txt at all.
	next := mustLoad(t, path, "fp")
	next.IsChanged("other.txt", []byte("y"))
	next.Commit(nil)
	require.NoError(t, next.Save())

	final := mustLoad(t, path, "fp")
	require.True(t, final.IsChanged("gone.txt", []byte("x")))
}

func TestFingerprintMismatchIgnoresCache(t *testing.T) {
	path := cachePath(t)
	c := mustLoad(t, path, "old-rules")
	c.IsChanged("a.txt", []byte("hello"))
	c.Commit(nil)
	require.NoError(t, c.Save())

	newer, err := Load(path, "new-rules")
	require.NoError(t, err)
	require.True(t, newer.IsChanged("a.txt", []byte("hello")))
}

func TestCorruptCacheIsReportedAndEmpty(t *testing.T) {
	path := cachePath(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte("{not json"), 0o600))

	c, err := Load(path, "fp")
	require.ErrorContains(t, err, "corrupt scan cache")
	require.NotNil(t, c)
	require.True(t, c.IsChanged("a.txt", []byte("hello")))
}

func TestSavedFileHoldsHashesNotContent(t *testing.T) {
	path := cachePath(t)
	c := mustLoad(t, path, "fp")
	c.IsChanged("a.txt", []byte("super secret content"))
	c.Commit(nil)
	require.NoError(t, c.Save())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotContains(t, string(data), "super secret content")

	var disk diskFormat
	require.NoError(t, json.Unmarshal(data, &disk))
	require.Len(t, disk.Files["a.txt"], 64, "SHA-256 hex digest")
}

func TestFingerprintChangesWithAnyPart(t *testing.T) {
	require.NotEqual(t, Fingerprint("a", "b"), Fingerprint("a", "c"))
	require.NotEqual(t, Fingerprint("ab", "c"), Fingerprint("a", "bc"))
}
