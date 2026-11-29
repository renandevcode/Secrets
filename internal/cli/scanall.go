/*
©AngelaMos | 2026
scanall.go

"scan-all" subcommand: scans every repository in a list into one report

Reads [[repos]] entries from a TOML file. Path entries are scanned as
directories; url entries are cloned to a temporary directory and scanned with
their git history, then the clone is deleted. Repositories are scanned
concurrently, up to --parallel at a time. A repository that fails does not stop
the others: its error is printed and the command exits non-zero after the
combined report. Finding paths are prefixed with the repository name.

Key exports:
  runScanAll - the cobra RunE for scan-all

Connects to:
  config/repos.go - LoadRepos reads the list
  source/clone.go - Clone fetches url entries
  engine/pipeline.go - scans each source
  reporter/reporter.go - writes the merged result
*/

package cli

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"

	"github.com/CarterPerez-dev/portia/internal/config"
	"github.com/CarterPerez-dev/portia/internal/engine"
	"github.com/CarterPerez-dev/portia/internal/reporter"
	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/internal/source"
	"github.com/CarterPerez-dev/portia/internal/ui"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

const defaultReposFile = ".portia/repos.toml"

var (
	reposFile string
	parallel  int
)

var scanAllCmd = &cobra.Command{
	Use:   "scan-all",
	Short: "Scan every repository listed in a config file",
	Args:  cobra.NoArgs,
	RunE:  runScanAll,
}

func init() {
	scanAllCmd.Flags().StringVar(
		&reposFile, "repos", defaultReposFile,
		"repository list (TOML with [[repos]] entries)",
	)
	scanAllCmd.Flags().IntVarP(
		&parallel, "parallel", "p", 4,
		"number of repositories scanned at the same time",
	)
	rootCmd.AddCommand(scanAllCmd)
}

func runScanAll(cmd *cobra.Command, _ []string) error {
	entries, err := config.LoadRepos(reposFile)
	if err != nil {
		return err
	}

	if !quiet && format == formatTerminal {
		ui.PrintBanner()
	}

	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)
	if err := rules.RegisterCustomRules(reg, customRulesFile); err != nil {
		return err
	}
	if err := applyRuleConfig(reg); err != nil {
		return err
	}

	start := time.Now()
	results, errs := scanRepos(cmd.Context(), reg, entries, parallel)

	failed := 0
	for i, scanErr := range errs {
		if scanErr != nil {
			failed++
			fmt.Fprintf(os.Stderr, "%s %s: %s\n",
				ui.Cross, entries[i].Name(), scanErr)
		}
	}

	merged := mergeResults(results, reg.Len())
	merged.Duration = time.Since(start)
	if err := reporter.New(format, reporter.Options{Remediate: remediate, Version: version}).
		Report(os.Stdout, merged); err != nil {
		return err
	}

	if failed > 0 {
		return fmt.Errorf("%d of %d repositories could not be scanned",
			failed, len(entries))
	}
	if exitCode && len(merged.Findings) > 0 {
		return errFindings
	}
	return nil
}

// scanRepos scans all entries with at most limit running at once. Results and
// errors are indexed like entries. Each goroutine stores its own outcome and
// returns nil, so one failure never cancels the others.
func scanRepos(
	ctx context.Context,
	reg *rules.Registry,
	entries []config.RepoEntry,
	limit int,
) ([]*types.ScanResult, []error) {
	results := make([]*types.ScanResult, len(entries))
	errs := make([]error, len(entries))

	var g errgroup.Group
	if limit > 0 {
		g.SetLimit(limit)
	}
	for i, entry := range entries {
		g.Go(func() error {
			results[i], errs[i] = scanRepo(ctx, reg, entry)
			return nil
		})
	}
	g.Wait() //nolint:errcheck // every goroutine returns nil
	return results, errs
}

// scanRepo scans one entry. A url clone is removed before it returns.
func scanRepo(
	ctx context.Context,
	reg *rules.Registry,
	entry config.RepoEntry,
) (*types.ScanResult, error) {
	excl := append(append([]string{}, excludes...), entry.Excludes...)

	var src source.Source
	if entry.URL != "" {
		dir, cleanup, err := source.Clone(
			ctx, entry.URL, entry.Branch, entry.Depth,
		)
		if err != nil {
			return nil, err
		}
		defer cleanup()
		src = source.NewGit(dir, "", "", entry.Depth, false, maxSize, excl)
	} else {
		if _, err := os.Stat(entry.Path); err != nil {
			return nil, err
		}
		src = source.NewDirectory(entry.Path, maxSize, excl)
	}

	res, err := engine.NewPipeline(reg).Run(ctx, src)
	if err != nil {
		return nil, err
	}

	for i := range res.Findings {
		res.Findings[i].FilePath = entry.Name() + "/" + res.Findings[i].FilePath
	}
	return res, nil
}

// mergeResults combines per-repository results into one report. Entries that
// failed (nil) contribute nothing.
func mergeResults(
	results []*types.ScanResult, ruleCount int,
) *types.ScanResult {
	merged := &types.ScanResult{TotalRules: ruleCount}
	for _, r := range results {
		if r == nil {
			continue
		}
		merged.TotalFiles += r.TotalFiles
		merged.Findings = append(merged.Findings, r.Findings...)
	}
	merged.TotalFindings = len(merged.Findings)
	return merged
}
