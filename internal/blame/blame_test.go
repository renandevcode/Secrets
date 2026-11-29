package blame

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

var commitTime = time.Date(2024, 1, 2, 10, 0, 0, 0, time.UTC)

type testRepo struct {
	dir string
	wt  *git.Worktree
}

func newTestRepo(t *testing.T) *testRepo {
	t.Helper()
	dir := t.TempDir()
	repo, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	wt, err := repo.Worktree()
	require.NoError(t, err)
	return &testRepo{dir: dir, wt: wt}
}

func (r *testRepo) write(t *testing.T, rel, content string) {
	t.Helper()
	full := filepath.Join(r.dir, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o750))
	require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
}

func (r *testRepo) commit(t *testing.T, rel, content string) plumbing.Hash {
	t.Helper()
	r.write(t, rel, content)
	_, err := r.wt.Add(rel)
	require.NoError(t, err)
	hash, err := r.wt.Commit("add "+rel, &git.CommitOptions{
		Author: &object.Signature{
			Name:  "Ana",
			Email: "ana@example.com",
			When:  commitTime,
		},
	})
	require.NoError(t, err)
	return hash
}

func finding(file string, line int, content string) types.Finding {
	return types.Finding{
		RuleID:      "test",
		FilePath:    file,
		LineNumber:  line,
		LineContent: content,
	}
}

func TestAnnotatesLineFromLastCommit(t *testing.T) {
	r := newTestRepo(t)
	hash := r.commit(t, "leak.txt", "first\nsecret-line\n")

	findings := []types.Finding{finding("leak.txt", 2, "secret-line")}
	New(r.dir).Annotate(findings)

	f := findings[0]
	require.Equal(t, hash.String(), f.CommitSHA)
	require.Equal(t, "ana@example.com", f.Author)
	require.True(t, commitTime.Equal(f.CommitDate), "date: %v", f.CommitDate)
}

func TestWorkingTreeChangeLeavesFindingUnattributed(t *testing.T) {
	r := newTestRepo(t)
	r.commit(t, "a.txt", "one\ntwo\n")

	// Uncommitted edit: line 2 no longer matches what HEAD has.
	r.write(t, "a.txt", "one\nchanged-now\n")

	findings := []types.Finding{finding("a.txt", 2, "changed-now")}
	New(r.dir).Annotate(findings)

	require.Empty(t, findings[0].CommitSHA)
	require.Empty(t, findings[0].Author)
}

func TestUntrackedFileIsSkipped(t *testing.T) {
	r := newTestRepo(t)
	r.commit(t, "tracked.txt", "x\n")
	r.write(t, "new.txt", "secret\n")

	findings := []types.Finding{finding("new.txt", 1, "secret")}
	New(r.dir).Annotate(findings)

	require.Empty(t, findings[0].CommitSHA)
}

func TestOutsideRepositoryIsNoop(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "a.txt"), []byte("secret\n"), 0o600))

	findings := []types.Finding{finding("a.txt", 1, "secret")}
	require.NotPanics(t, func() { New(dir).Annotate(findings) })
	require.Empty(t, findings[0].CommitSHA)
}

func TestScanRootInsideRepositoryIsMapped(t *testing.T) {
	r := newTestRepo(t)
	hash := r.commit(t, "sub/leak.txt", "secret-line\n")

	// Scanning only sub/ reports paths relative to sub/.
	findings := []types.Finding{finding("leak.txt", 1, "secret-line")}
	New(filepath.Join(r.dir, "sub")).Annotate(findings)

	require.Equal(t, hash.String(), findings[0].CommitSHA)
}

func TestExistingCommitIsNotOverwritten(t *testing.T) {
	r := newTestRepo(t)
	r.commit(t, "a.txt", "secret\n")

	f := finding("a.txt", 1, "secret")
	f.CommitSHA = "from-history"
	findings := []types.Finding{f}
	New(r.dir).Annotate(findings)

	require.Equal(t, "from-history", findings[0].CommitSHA)
}
