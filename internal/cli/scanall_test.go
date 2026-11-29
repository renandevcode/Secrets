package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/internal/config"
	"github.com/CarterPerez-dev/portia/internal/rules"
)

const leakLine = "see AKIAIOSFODNN7EXAMPLE here\n"

func builtinRegistry(t *testing.T) *rules.Registry {
	t.Helper()
	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)
	return reg
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

// makeRemote creates a git repository with one commit containing leak.txt.
func makeRemote(t *testing.T, dir string) {
	t.Helper()
	repo, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	wt, err := repo.Worktree()
	require.NoError(t, err)
	writeFile(t, filepath.Join(dir, "leak.txt"), leakLine)
	_, err = wt.Add("leak.txt")
	require.NoError(t, err)
	_, err = wt.Commit("add leak", &git.CommitOptions{
		Author: &object.Signature{Name: "Ana", Email: "ana@example.com"},
	})
	require.NoError(t, err)
}

func TestScanAllMergesRepositoriesWithPrefixes(t *testing.T) {
	base := t.TempDir()
	leaky := filepath.Join(base, "leaky")
	clean := filepath.Join(base, "clean")
	writeFile(t, filepath.Join(leaky, "config.txt"), leakLine)
	writeFile(t, filepath.Join(clean, "readme.txt"), "nothing here\n")

	entries := []config.RepoEntry{
		{Path: leaky},
		{Path: clean},
	}
	results, errs := scanRepos(context.Background(),
		builtinRegistry(t), entries, 2)

	require.NoError(t, errs[0])
	require.NoError(t, errs[1])

	merged := mergeResults(results, 150)
	require.Equal(t, 1, merged.TotalFindings)
	require.Equal(t, "leaky/config.txt", merged.Findings[0].FilePath)
	require.Equal(t, 2, merged.TotalFiles)
}

func TestScanAllKeepsGoingWhenOneRepoFails(t *testing.T) {
	base := t.TempDir()
	leaky := filepath.Join(base, "leaky")
	writeFile(t, filepath.Join(leaky, "config.txt"), leakLine)

	entries := []config.RepoEntry{
		{Path: filepath.Join(base, "missing")},
		{Path: leaky},
	}
	results, errs := scanRepos(context.Background(),
		builtinRegistry(t), entries, 1)

	require.Error(t, errs[0], "missing path must fail")
	require.NoError(t, errs[1])

	merged := mergeResults(results, 150)
	require.Equal(t, 1, merged.TotalFindings, "healthy repo reported")
}

func TestScanAllClonesUrlEntries(t *testing.T) {
	base := t.TempDir()
	remote := filepath.Join(base, "remote-svc")
	makeRemote(t, remote)

	entries := []config.RepoEntry{{URL: "file://" + remote, Depth: 5}}
	results, errs := scanRepos(context.Background(),
		builtinRegistry(t), entries, 1)

	require.NoError(t, errs[0])
	require.Len(t, results[0].Findings, 1)

	f := results[0].Findings[0]
	require.Equal(t, "remote-svc/leak.txt", f.FilePath)
	require.Equal(t, "ana@example.com", f.Author)
	require.NotEmpty(t, f.CommitSHA)
}

func TestScanAllCommandReturnsErrFindings(t *testing.T) {
	resetScanFlags(t)
	t.Cleanup(func() { reposFile = defaultReposFile })

	base := t.TempDir()
	leaky := filepath.Join(base, "leaky")
	writeFile(t, filepath.Join(leaky, "config.txt"), leakLine)
	list := filepath.Join(base, "repos.toml")
	writeFile(t, list, "[[repos]]\npath = \""+leaky+"\"\n")

	rootCmd.SetArgs([]string{"scan-all", "--repos", list, "--exit-code"})
	require.ErrorIs(t, run(), errFindings)
}
