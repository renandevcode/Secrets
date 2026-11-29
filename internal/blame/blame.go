/*
©AngelaMos | 2026
blame.go

Attributes directory-scan findings to the commit that last changed their line

Used by the --blame flag. For each finding, the file is blamed at HEAD and the
line is matched by number. The match is accepted only when the blamed text is
identical to the text the scanner read. If the working tree differs from HEAD,
the line numbers no longer correspond, so the finding is left unattributed.
Files outside a git repository, untracked files and repositories without
commits are skipped silently. Blame results are cached per file for one run.

Key exports:
  Annotator - attaches commit, author and date to findings
  New - opens the repository that contains a scan root, if any

Connects to:
  cli/scan.go - builds an Annotator when --blame is set and calls Annotate
  pkg/types/types.go - writes CommitSHA, Author and CommitDate on findings
*/

package blame

import (
	"path"
	"path/filepath"
	"strings"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

// Annotator attaches blame data to findings. The zero value is valid and does
// nothing, which is what New returns outside a repository.
type Annotator struct {
	commit *object.Commit
	// prefix is the scan root's path inside the repository, slash-separated,
	// or empty when the scan root is the repository root.
	prefix string
	cache  map[string]*git.BlameResult
}

// New opens the git repository containing root (searching parent directories)
// and blames HEAD. It never fails: when there is no usable repository the
// returned Annotator does nothing.
func New(root string) *Annotator {
	abs, err := filepath.Abs(root)
	if err != nil {
		return &Annotator{}
	}

	repo, err := git.PlainOpenWithOptions(abs, &git.PlainOpenOptions{
		DetectDotGit: true,
	})
	if err != nil {
		return &Annotator{}
	}

	wt, err := repo.Worktree()
	if err != nil {
		return &Annotator{}
	}

	head, err := repo.Head()
	if err != nil {
		return &Annotator{}
	}

	commit, err := repo.CommitObject(head.Hash())
	if err != nil {
		return &Annotator{}
	}

	prefix, err := scanPrefix(wt.Filesystem.Root(), abs)
	if err != nil {
		return &Annotator{}
	}

	return &Annotator{
		commit: commit,
		prefix: prefix,
		cache:  make(map[string]*git.BlameResult),
	}
}

// Annotate sets CommitSHA, Author and CommitDate on each finding that does not
// already have a commit and whose line can be matched in the blame result.
func (a *Annotator) Annotate(findings []types.Finding) {
	if a.commit == nil {
		return
	}

	for i := range findings {
		f := &findings[i]
		if f.CommitSHA != "" {
			continue
		}

		res := a.blameFile(path.Join(a.prefix, filepath.ToSlash(f.FilePath)))
		if res == nil {
			continue
		}

		idx := f.LineNumber - 1
		if idx < 0 || idx >= len(res.Lines) {
			continue
		}

		line := res.Lines[idx]
		if !sameLine(line.Text, f.LineContent) {
			continue
		}

		f.CommitSHA = line.Hash.String()
		f.Author = line.Author
		f.CommitDate = line.Date
	}
}

// blameFile returns the blame for one repository path. Failures are cached as
// nil so a file that cannot be blamed is not retried for every finding.
func (a *Annotator) blameFile(repoPath string) *git.BlameResult {
	if res, ok := a.cache[repoPath]; ok {
		return res
	}

	res, err := git.Blame(a.commit, repoPath)
	if err != nil {
		res = nil
	}
	a.cache[repoPath] = res
	return res
}

func sameLine(blamed, scanned string) bool {
	return strings.TrimRight(blamed, "\r") == strings.TrimRight(scanned, "\r")
}

// scanPrefix returns the slash-separated path of root relative to the
// repository root. Symlinks are resolved first, so that paths reported by
// different APIs (for example /tmp versus /private/tmp) still compare equal.
func scanPrefix(worktreeRoot, root string) (string, error) {
	wtReal, err := filepath.EvalSymlinks(worktreeRoot)
	if err != nil {
		return "", err
	}
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}

	rel, err := filepath.Rel(wtReal, rootReal)
	if err != nil {
		return "", err
	}
	if rel == "." {
		return "", nil
	}
	return filepath.ToSlash(rel), nil
}
