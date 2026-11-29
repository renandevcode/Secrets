package remediation

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/internal/rules"
)

// Guards against typos: every mapped ID must be a real builtin rule.
func TestEveryMappedRuleExists(t *testing.T) {
	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)

	for id := range byRule {
		_, ok := reg.Get(id)
		require.True(t, ok, "remediation for unknown rule %q", id)
	}
}

func TestEveryEntryHasSteps(t *testing.T) {
	for id, rem := range byRule {
		require.NotEmpty(t, rem.Steps, id)
	}
	require.NotEmpty(t, generic.Steps)
}

func TestForReturnsSpecificOrGeneric(t *testing.T) {
	aws := For("aws-access-key-id")
	require.Equal(t, "aws sts get-caller-identity", aws.CLICommand)

	unknown := For("no-such-rule")
	require.Equal(t, generic.Steps, unknown.Steps)
}
