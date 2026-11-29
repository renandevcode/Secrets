/*
©AngelaMos | 2026
repos.go

Repository list for "portia scan-all"

Reads a TOML file with [[repos]] entries. Each entry names either a local
directory (path) or a git URL to clone. Unknown keys are rejected, so a typo
such as "exlcudes" is an error instead of a silently ignored setting.

Key exports:
  RepoEntry - one repository to scan
  LoadRepos - reads and validates the repository list

Connects to:
  cli/scanall.go - reads the list and scans each entry
*/

package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
)

// RepoEntry is one [[repos]] table. Exactly one of Path or URL must be set.
type RepoEntry struct {
	Path     string   `toml:"path"`
	URL      string   `toml:"url"`
	Branch   string   `toml:"branch"`
	Depth    int      `toml:"depth"`
	Excludes []string `toml:"excludes"`
}

// Name returns a short label for the entry: the last path element, or the
// repository name taken from the URL, without a ".git" suffix.
func (r RepoEntry) Name() string {
	src := r.URL
	if r.URL == "" {
		// Resolve "." and relative paths to a real directory name.
		if abs, err := filepath.Abs(r.Path); err == nil {
			src = abs
		} else {
			src = r.Path
		}
	}
	name := filepath.Base(strings.TrimRight(filepath.ToSlash(src), "/"))
	return strings.TrimSuffix(name, ".git")
}

type reposFile struct {
	Repos []RepoEntry `toml:"repos"`
}

// LoadRepos reads the repository list at path and validates each entry.
func LoadRepos(path string) ([]RepoEntry, error) {
	// The path is the user's own list of repositories.
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var file reposFile
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(file.Repos) == 0 {
		return nil, fmt.Errorf("%s: no [[repos]] entries", path)
	}

	for i, r := range file.Repos {
		if err := validateRepo(r); err != nil {
			return nil, fmt.Errorf("%s: repos #%d: %w", path, i+1, err)
		}
	}
	return file.Repos, nil
}

func validateRepo(r RepoEntry) error {
	switch {
	case r.Path != "" && r.URL != "":
		return errors.New("set either path or url, not both")
	case r.Path == "" && r.URL == "":
		return errors.New("set path or url")
	}
	if r.Depth < 0 {
		return errors.New("depth must not be negative")
	}
	if r.Branch != "" && r.URL == "" {
		return errors.New("branch only applies to url entries")
	}
	return nil
}
