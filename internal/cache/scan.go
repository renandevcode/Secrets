/*
©AngelaMos | 2026
scan.go

Incremental scan cache: skips files that already scanned clean

Stores the SHA-256 of every file that produced no findings on the last scan,
keyed by its path relative to the scanned root. On the next scan a file whose
hash is unchanged is skipped. Files with findings are never stored, so the
cache holds hashes only and no secret is written to disk.

The cache is tied to a fingerprint of the scanner state (Portia version and
the enabled rules). When the fingerprint changes, the whole cache is ignored
and rebuilt. A corrupt or unreadable cache is never fatal: the caller gets an
empty cache plus an error to report.

Key exports:
  ScanCache - per-file clean hashes for one scan root
  Load - reads the cache at a path, ignoring stale or corrupt data
  Fingerprint - combines scanner-state parts into one comparison key

Connects to:
  source/directory.go - calls IsChanged for each file before chunking it
  cli/scan.go - loads the cache, calls Commit and Save after a scan
*/

package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	// DefaultDir is created inside the scanned root.
	DefaultDir = ".portia-cache"
	// DefaultFile is the cache file name inside DefaultDir.
	DefaultFile = "scan.json"

	formatVersion = 1
)

// ScanCache tracks files that scanned clean in the previous run (files) and
// the hashes of files seen in the current run (pending).
type ScanCache struct {
	path        string
	fingerprint string
	files       map[string]string
	pending     map[string]string
}

type diskFormat struct {
	Format      int               `json:"format"`
	Fingerprint string            `json:"fingerprint"`
	Files       map[string]string `json:"files"`
}

// Load reads the cache at path. A missing file, a different format, or a
// different fingerprint all yield an empty cache with no error. A corrupt or
// unreadable file also yields an empty cache, together with an error the
// caller may report.
func Load(path, fingerprint string) (*ScanCache, error) {
	c := newScanCache(path, fingerprint)

	// The path is inside the directory the user asked to scan.
	data, err := os.ReadFile(path) //nolint:gosec
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("read scan cache: %w", err)
	}

	var disk diskFormat
	if err := json.Unmarshal(data, &disk); err != nil {
		return c, fmt.Errorf("ignoring corrupt scan cache: %w", err)
	}
	if disk.Format != formatVersion || disk.Fingerprint != fingerprint {
		return c, nil
	}
	if disk.Files != nil {
		c.files = disk.Files
	}
	return c, nil
}

func newScanCache(path, fingerprint string) *ScanCache {
	return &ScanCache{
		path:        path,
		fingerprint: fingerprint,
		files:       make(map[string]string),
		pending:     make(map[string]string),
	}
}

// IsChanged reports whether the file must be scanned. It returns false only
// when the file's content matches a hash recorded as clean. Every call also
// marks the file as seen in this run, so Commit can update its entry.
func (c *ScanCache) IsChanged(relPath string, content []byte) bool {
	sum := hashContent(content)
	c.pending[relPath] = sum
	return c.files[relPath] != sum
}

// Commit ends a scan. Files seen in this run with no findings are stored with
// their hash. Files listed in dirty (those with findings) are not stored. Files
// not seen in this run are dropped, which removes deleted files.
func (c *ScanCache) Commit(dirty map[string]bool) {
	files := make(map[string]string, len(c.pending))
	for rel, sum := range c.pending {
		if !dirty[rel] {
			files[rel] = sum
		}
	}
	c.files = files
	c.pending = make(map[string]string)
}

// Save writes the cache to the path it was loaded from. It creates the
// directory if needed and replaces the file atomically via a temp file.
func (c *ScanCache) Save() error {
	if err := os.MkdirAll(filepath.Dir(c.path), 0o750); err != nil {
		return fmt.Errorf("create cache dir: %w", err)
	}

	data, err := json.MarshalIndent(diskFormat{
		Format:      formatVersion,
		Fingerprint: c.fingerprint,
		Files:       c.files,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode scan cache: %w", err)
	}

	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write scan cache: %w", err)
	}
	if err := os.Rename(tmp, c.path); err != nil {
		return fmt.Errorf("replace scan cache: %w", err)
	}
	return nil
}

// Fingerprint joins scanner-state parts into one comparison key. A change in
// any part produces a different key.
func Fingerprint(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func hashContent(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}
