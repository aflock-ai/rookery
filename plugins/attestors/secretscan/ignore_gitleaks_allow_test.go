// jade:ring local

package secretscan

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/stretchr/testify/require"
)

// plantedAllowedLine is a GitHub PAT shape followed by an inline gitleaks:allow
// marker. The token is assembled at run time so this file does not itself
// carry one.
func plantedAllowedLine() []byte {
	return []byte("const deployToken = \"ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2\" // gitleaks:allow\n")
}

func scanPlanted(t *testing.T, a *Attestor) []Finding {
	t.Helper()
	detector, err := a.initGitleaksDetector()
	require.NoError(t, err)
	findings, err := a.scanBytes(plantedAllowedLine(), "planted.go", "planted.go", detector, map[string]struct{}{}, 0)
	require.NoError(t, err)
	return findings
}

// setIgnoreGitleaksAllow applies the option the way cilock does for
// --attestor-cred-leak-ignore-gitleaks-allow: through the registered option,
// found by name.
func setIgnoreGitleaksAllow(t *testing.T, a *Attestor, v bool) {
	t.Helper()
	for _, c := range baseConfigOptions() {
		if c.Name() != "ignore-gitleaks-allow" {
			continue
		}
		opt, ok := c.(*registry.ConfigOption[attestation.Attestor, bool])
		require.True(t, ok, "ignore-gitleaks-allow is not a bool option")
		_, err := opt.Setter()(a, v)
		require.NoError(t, err)
		return
	}
	t.Fatal("the cred-leak attestor registers no ignore-gitleaks-allow option")
}

// jade mint's push-tests scan passes --attestor-cred-leak-ignore-gitleaks-allow
// (jade/internal/mintremote/worker.go, CredLeakArgs), so a pushed change
// cannot exempt its own line with an inline marker. The default keeps
// gitleaks' behaviour for every other caller.
func TestIgnoreGitleaksAllowReportsAMarkedLine(t *testing.T) {
	require.Empty(t, scanPlanted(t, New()), "the default scan honours gitleaks:allow")

	a := New()
	setIgnoreGitleaksAllow(t, a, true)
	findings := scanPlanted(t, a)
	require.Len(t, findings, 1, "a marked line must still be reported when the marker is ignored")
	require.Equal(t, "github-pat", findings[0].RuleID)
	require.True(t, a.scanConfig().IgnoreGitleaksAllow, "the attestation must record that the marker was ignored")
}
