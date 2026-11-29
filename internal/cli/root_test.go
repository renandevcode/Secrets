package cli

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// Regression test: run() used to pass rootCmd.Context() (nil before
// ExecuteContext) to signal.NotifyContext, panicking on every invocation.
func TestRunDoesNotPanic(t *testing.T) {
	rootCmd.SetArgs([]string{"config", "rules"})
	t.Cleanup(func() { rootCmd.SetArgs(nil) })

	require.NotPanics(t, func() {
		require.NoError(t, run())
	})
}

// testdata contains known secrets, so a scan must report findings.
const testdataDir = "../../testdata"

func resetScanFlags(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		exitCode = false
		quiet = false
		noCache = false
		useBlame = false
		// cobra keeps the context of a previous Execute on each subcommand;
		// run() cancels it, so give every command a fresh one for the next run.
		for _, sub := range rootCmd.Commands() {
			sub.SetContext(context.Background())
		}
	})
}

func TestExitCodeFlagReturnsErrFindings(t *testing.T) {
	resetScanFlags(t)
	rootCmd.SetArgs([]string{"scan", "--exit-code", testdataDir})

	err := run()
	require.ErrorIs(t, err, errFindings)
}

func TestQuietFlagKeepsFindingsAndExitCode(t *testing.T) {
	resetScanFlags(t)
	rootCmd.SetArgs([]string{"scan", "-q", "--exit-code", testdataDir})

	require.ErrorIs(t, run(), errFindings)
	require.True(t, quiet)
}

func TestWithoutExitCodeFlagFindingsAreNotAnError(t *testing.T) {
	resetScanFlags(t)
	rootCmd.SetArgs([]string{"scan", testdataDir})

	require.NoError(t, run())
}
