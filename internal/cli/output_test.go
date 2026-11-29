package cli

import (
	"encoding/json"
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// captureStdout runs fn and returns what it wrote to os.Stdout.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)

	orig := os.Stdout
	os.Stdout = w
	t.Cleanup(func() { os.Stdout = orig })

	type readResult struct {
		data string
		err  error
	}
	done := make(chan readResult)
	go func() {
		data, err := io.ReadAll(r)
		done <- readResult{string(data), err}
	}()

	runErr := fn()
	require.NoError(t, w.Close())
	os.Stdout = orig
	res := <-done
	require.NoError(t, res.err)
	return res.data, runErr
}

// Regression: the banner and spinner used to be written to stdout even with
// -f json, which made the output unparseable.
func TestJSONOutputIsPureJSON(t *testing.T) {
	resetScanFlags(t)
	t.Cleanup(func() { format = "" })

	rootCmd.SetArgs([]string{"scan", "-f", "json", testdataDir})
	out, err := captureStdout(t, run)
	require.NoError(t, err)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &parsed),
		"stdout must be a single JSON document, got: %.80q", out)
}
