/*
©AngelaMos | 2026
scan.go

"scan" subcommand and shared scan execution logic

Implements "portia scan [path]" for directory scanning and provides
executeScan() which both scan and git commands use. Spins up the pipeline,
optionally checks findings against HIBP (generic-password and generic-secret
rules only), picks the reporter, and writes output to stdout.

Key exports:
  executeScan - shared scan driver called by runScan and runGit
  checkHIBP - annotates generic-password/secret findings with breach data
  applyRuleConfig - applies cfg.Rules.Disable to the rule registry

Connects to:
  cli/root.go - registered as scanCmd, reads global flags
  cli/git.go - calls executeScan() and applyRuleConfig()
  engine/pipeline.go - creates and runs Pipeline
  hibp/client.go - creates Client and calls Check() for HIBP verification
  reporter/reporter.go - calls New(format) and Report()
  source/directory.go - constructs NewDirectory() source
*/

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/portia/internal/blame"
	"github.com/CarterPerez-dev/portia/internal/cache"
	"github.com/CarterPerez-dev/portia/internal/engine"
	"github.com/CarterPerez-dev/portia/internal/hibp"
	"github.com/CarterPerez-dev/portia/internal/reporter"
	"github.com/CarterPerez-dev/portia/internal/rules"
	"github.com/CarterPerez-dev/portia/internal/source"
	"github.com/CarterPerez-dev/portia/internal/ui"
	"github.com/CarterPerez-dev/portia/pkg/types"
)

// customRulesFile is read from the current directory when it exists.
const customRulesFile = ".portia/rules.yml"

// errFindings is returned when --exit-code is set and secrets were found.
// Execute maps it to exit status 1 without printing an error message.
var errFindings = errors.New("secrets found")

var scanCmd = &cobra.Command{
	Use:   "scan [path]",
	Short: "Scan a directory for secrets",
	Args:  cobra.MaximumNArgs(1),
	RunE:  runScan,
}

func runScan(cmd *cobra.Command, args []string) error {
	path := "."
	if len(args) > 0 {
		path = args[0]
	}

	// The banner is decoration for humans; it would corrupt JSON and SARIF.
	if !quiet && format == formatTerminal {
		ui.PrintBanner()
	}

	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)
	if err := rules.RegisterCustomRules(reg, customRulesFile); err != nil {
		return err
	}
	applyRuleConfig(reg)

	// The cache lives inside the scanned directory, so it applies only when
	// the target is a directory.
	var scanCache *cache.ScanCache
	if info, err := os.Stat(path); err == nil && info.IsDir() && !noCache {
		scanCache = loadScanCache(path, reg)
	}

	src := source.NewDirectory(path, maxSize, excludes)
	src.Cache = scanCache

	var annotator *blame.Annotator
	if useBlame {
		annotator = blame.New(path)
	}

	return executeScan(cmd.Context(), reg, src, scanCache, annotator)
}

// loadScanCache opens the cache inside the scanned root. A cache that cannot
// be read is reported and replaced by an empty one; it never stops the scan.
func loadScanCache(root string, reg *rules.Registry) *cache.ScanCache {
	fingerprint := cache.Fingerprint(version, reg.Fingerprint())
	file := filepath.Join(root, cache.DefaultDir, cache.DefaultFile)

	c, err := cache.Load(file, fingerprint)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s %s\n", ui.Warning, err)
	}
	return c
}

// dirtyFiles returns the relative paths of files that produced findings.
func dirtyFiles(findings []types.Finding) map[string]bool {
	dirty := make(map[string]bool, len(findings))
	for _, f := range findings {
		dirty[f.FilePath] = true
	}
	return dirty
}

// executeScan runs the pipeline and reports. scanCache is nil when the cache
// is off (git scans, --no-cache). annotator is nil unless --blame is set.
func executeScan(
	ctx context.Context,
	reg *rules.Registry,
	src source.Source,
	scanCache *cache.ScanCache,
	annotator *blame.Annotator,
) error {
	spin := ui.NewSpinner("Scanning for secrets...")
	// The spinner writes to stdout, so it is shown only for terminal output.
	if !verbose && !quiet && format == formatTerminal {
		spin.Start()
	}

	start := time.Now()
	p := engine.NewPipeline(reg)
	p.SetVerbose(verbose)
	result, err := p.Run(ctx, src)
	spin.Stop()

	if err != nil {
		return err
	}

	result.Duration = time.Since(start)

	if annotator != nil {
		annotator.Annotate(result.Findings)
	}

	if scanCache != nil {
		scanCache.Commit(dirtyFiles(result.Findings))
		if err := scanCache.Save(); err != nil {
			fmt.Fprintf(os.Stderr, "%s %s\n", ui.Warning, err)
		}
	}

	if enableHIBP && len(result.Findings) > 0 {
		checkHIBP(ctx, result)
	}

	rep := reporter.New(format, reporter.Options{Remediate: remediate})
	if err := rep.Report(os.Stdout, result); err != nil {
		return err
	}

	if exitCode && len(result.Findings) > 0 {
		return errFindings
	}
	return nil
}

func checkHIBP(ctx context.Context, result *types.ScanResult) {
	client := hibp.NewClient()
	spin := ui.NewSpinner("Checking HIBP breach database...")
	spin.Start()
	defer spin.Stop()

	for i := range result.Findings {
		f := &result.Findings[i]
		if f.Secret == "" {
			continue
		}

		if f.RuleID != "generic-password" &&
			f.RuleID != "generic-secret" {
			f.HIBPStatus = types.HIBPSkipped
			continue
		}

		res, err := client.Check(ctx, f.Secret)
		result.HIBPChecked++

		if err != nil {
			f.HIBPStatus = types.HIBPError
			continue
		}

		if res.Breached {
			f.HIBPStatus = types.HIBPBreached
			f.BreachCount = res.Count
			result.HIBPBreached++
		} else {
			f.HIBPStatus = types.HIBPClean
		}
	}
}

func applyRuleConfig(reg *rules.Registry) {
	if cfg == nil {
		return
	}
	if len(cfg.Rules.Disable) > 0 {
		reg.Disable(cfg.Rules.Disable...)
	}
}
