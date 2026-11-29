package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func writeRepos(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "repos.toml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestLoadReposValid(t *testing.T) {
	path := writeRepos(t, `
[[repos]]
path = "/home/dev/api-server"
excludes = ["vendor/"]

[[repos]]
url = "https://github.com/org/service.git"
branch = "main"
depth = 50
`)
	repos, err := LoadRepos(path)
	require.NoError(t, err)
	require.Len(t, repos, 2)
	require.Equal(t, []string{"vendor/"}, repos[0].Excludes)
	require.Equal(t, "main", repos[1].Branch)
	require.Equal(t, 50, repos[1].Depth)
}

func TestLoadReposRejectsInvalidEntries(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr string
	}{
		{"no entries", "", "no [[repos]] entries"},
		{"path and url", `
[[repos]]
path = "/a"
url = "https://x/y.git"`, "either path or url"},
		{"neither", `
[[repos]]
excludes = ["x"]`, "set path or url"},
		{"branch on path", `
[[repos]]
path = "/a"
branch = "main"`, "branch only applies to url"},
		{"negative depth", `
[[repos]]
url = "https://x/y.git"
depth = -1`, "depth must not be negative"},
		{"unknown key", `
[[repos]]
path = "/a"
exlcudes = ["x"]`, "strict mode"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadRepos(writeRepos(t, tt.content))
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestRepoEntryName(t *testing.T) {
	require.Equal(t, "api-server",
		RepoEntry{Path: "/home/dev/api-server/"}.Name())
	require.Equal(t, "service",
		RepoEntry{URL: "https://github.com/org/service.git"}.Name())

	abs, err := filepath.Abs(".")
	require.NoError(t, err)
	require.Equal(t, filepath.Base(abs), RepoEntry{Path: "."}.Name(),
		"'.' must resolve to the directory name, not '.'")
}
