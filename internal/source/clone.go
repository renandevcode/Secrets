/*
©AngelaMos | 2026
clone.go

Temporary shallow clones for remote repositories

Clones a git URL into a fresh temporary directory so it can be scanned like a
local repository. The caller must invoke the returned cleanup function, which
deletes the directory. Only the requested branch is fetched, and depth limits
the history, which keeps scans of large remotes small.

Key exports:
  Clone - clones a URL and returns the directory and its cleanup function

Connects to:
  cli/scanall.go - clones "url" entries before scanning them
*/

package source

import (
	"context"
	"fmt"
	"os"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
)

// Clone fetches url into a new temporary directory. depth 0 means full
// history. The returned cleanup removes the directory and must always be
// called, including when err is nil.
func Clone(
	ctx context.Context, url, branch string, depth int,
) (string, func(), error) {
	dir, err := os.MkdirTemp("", "portia-clone-")
	if err != nil {
		return "", func() {}, fmt.Errorf("create temp dir: %w", err)
	}
	cleanup := func() {
		os.RemoveAll(dir) //nolint:errcheck
	}

	opts := &git.CloneOptions{
		URL:  url,
		Tags: git.NoTags,
	}
	if depth > 0 {
		opts.Depth = depth
	}
	if branch != "" {
		opts.ReferenceName = plumbing.NewBranchReferenceName(branch)
		opts.SingleBranch = true
	}

	if _, err := git.PlainCloneContext(ctx, dir, false, opts); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("clone %s: %w", url, err)
	}
	return dir, cleanup, nil
}
