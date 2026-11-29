package reporter

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

func remediationResult() *types.ScanResult {
	return &types.ScanResult{
		Findings: []types.Finding{{
			RuleID:      "aws-access-key-id",
			Description: "AWS Access Key ID",
			Severity:    types.SeverityCritical,
			Secret:      "AKIAIOSFODNN7EXAMPLE",
			FilePath:    "config.py",
			LineNumber:  1,
		}},
		TotalFindings: 1,
	}
}

func TestTerminalShowsRemediationOnlyWhenEnabled(t *testing.T) {
	var on, off bytes.Buffer
	require.NoError(
		t,
		(&Terminal{Remediate: true}).Report(&on, remediationResult()),
	)
	require.NoError(t, (&Terminal{}).Report(&off, remediationResult()))

	require.Contains(t, on.String(), "Rotation steps")
	require.Contains(t, on.String(), "aws sts get-caller-identity")
	require.NotContains(t, off.String(), "Rotation steps")
}

func TestJSONRemediationIsOmittedWhenDisabled(t *testing.T) {
	var on, off bytes.Buffer
	require.NoError(
		t,
		(&JSON{Remediate: true}).Report(&on, remediationResult()),
	)
	require.NoError(t, (&JSON{}).Report(&off, remediationResult()))

	var withRem, without struct {
		Findings []map[string]any `json:"findings"`
	}
	require.NoError(t, json.Unmarshal(on.Bytes(), &withRem))
	require.NoError(t, json.Unmarshal(off.Bytes(), &without))

	require.Contains(t, withRem.Findings[0], "remediation")
	require.NotContains(t, without.Findings[0], "remediation")
	require.NotContains(t, off.String(), `"remediation"`)
}

func TestSARIFCarriesRemediationProperty(t *testing.T) {
	var on bytes.Buffer
	require.NoError(
		t,
		(&SARIF{Remediate: true}).Report(&on, remediationResult()),
	)
	require.Contains(t, on.String(), `"remediation"`)
	require.Contains(t, on.String(), `"cliCommand"`)
}

// Regression: with no findings, SARIF "results" must be an empty array, not
// null (which GitHub Code Scanning rejects).
func TestSARIFEmptyResultsIsArray(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, (&SARIF{}).Report(&buf, &types.ScanResult{}))

	var log struct {
		Runs []struct {
			Results []any `json:"results"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &log))
	require.NotNil(t, log.Runs[0].Results, "results must not be null")
	require.Empty(t, log.Runs[0].Results)
	require.Contains(t, buf.String(), `"results": []`)
}

func TestSARIFDriverVersionComesFromOptions(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(
		t,
		New(
			"sarif",
			Options{Version: "v9.8.7"},
		).Report(&buf, &types.ScanResult{}),
	)
	require.Contains(t, buf.String(), `"version": "v9.8.7"`)
	require.NotContains(t, buf.String(), `"version": "1.0.0"`)
}
