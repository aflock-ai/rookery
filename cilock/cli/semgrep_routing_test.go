// jade:ring local

package cli

import (
	"sort"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	// Linked as cmd/cilock links it, so the test sees what the binary sees.
	_ "github.com/aflock-ai/rookery/plugins/attestors/semgrep"
)

// semgrep is a registered attestor with its own plugin detector, and no
// detection-only catalog entry shadows it: the catalog registers first, so a
// leftover entry would win the registry and the plugin's pre-gate warning,
// which is what routes a non-native run to sarif, would never fire.
func TestSemgrepIsRegisteredWithItsOwnDetector(t *testing.T) {
	var registered bool
	for _, e := range attestation.RegistrationEntries() {
		registered = registered || e.Name == "semgrep"
	}
	require.True(t, registered, "semgrep must be a registered attestor name")

	d, ok, err := detection.Default().Lookup("semgrep")
	require.NoError(t, err)
	require.True(t, ok)
	assert.False(t, d.DetectionOnly, "the semgrep detector must be the plugin's, not a catalog entry")
	assert.Equal(t, []string{"sarif"}, d.EmitsFormats)
}

// Every semgrep spelling routes to exactly one attestor, in run and in plan:
// the native report to semgrep, anything else to sarif. One format per step,
// because a format attestor with nothing to read fails the run.
func TestSemgrepRoutesByOutputMode(t *testing.T) {
	cases := map[string]struct {
		argv []string
		want string
	}{
		"--json --output":    {[]string{"semgrep", "--config", "p/python", "--json", "--output", "r.json", "."}, "semgrep"},
		"--json-output f":    {[]string{"semgrep", "--config", "p/python", "--json-output", "r.json", "."}, "semgrep"},
		"--json-output=f":    {[]string{"semgrep", "--config", "p/python", "--json-output=r.json", "."}, "semgrep"},
		"--json first":       {[]string{"semgrep", "--json", "--config", "p/python", "--output", "r.json", "."}, "semgrep"},
		"--sarif --output":   {[]string{"semgrep", "--config", "p/python", "--sarif", "--output", "r.sarif", "."}, "sarif"},
		"--sarif-output=f":   {[]string{"semgrep", "--config", "p/python", "--sarif-output=r.sarif", "."}, "sarif"},
		"neither":            {[]string{"semgrep", "--config", "p/python", "."}, "sarif"},
		"scan subcommand":    {[]string{"semgrep", "scan", "--config", "p/python", "--sarif", "."}, "sarif"},
		"scan --json":        {[]string{"semgrep", "scan", "--config", "p/python", "--json", "--output", "r.json", "."}, "semgrep"},
		"both, json wins":    {[]string{"semgrep", "--config", "p/python", "--sarif", "--json-output", "r.json", "."}, "semgrep"},
		"json and sarif out": {[]string{"semgrep", "--config", "p/python", "--json-output=r.json", "--sarif-output=r.sarif", "."}, "semgrep"},
		// "--json" spelled inside a file name or after "--" is not the flag.
		"--json in a sarif file name":    {[]string{"semgrep", "--config", "p/python", "--sarif", "--output", "semgrep--json.sarif", "."}, "sarif"},
		"--json in --sarif-output=":      {[]string{"semgrep", "--config", "p/python", "--sarif-output=out--json.sarif", "."}, "sarif"},
		"a target named --json after --": {[]string{"semgrep", "--config", "p/python", "--sarif", "--output", "r.sarif", "--", "--json"}, "sarif"},
		// An option's value spelled like the flag is the value, not the flag.
		"--json as the --output file":   {[]string{"semgrep", "--config", "p/python", "--sarif", "--output", "--json", "."}, "sarif"},
		"--json as the -o file":         {[]string{"semgrep", "--config", "p/python", "--sarif", "-o", "--json", "."}, "sarif"},
		"--json as the --config value":  {[]string{"semgrep", "--sarif", "--config", "--json", "."}, "sarif"},
		"--json after a consumed value": {[]string{"semgrep", "--output", "r.json", "--json", "--config", "p/python", "."}, "semgrep"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			wd := t.TempDir()
			ran := detectCatalogAttestors(tc.argv, wd, false, true)
			other := "sarif"
			if tc.want == "sarif" {
				other = "semgrep"
			}
			assert.Contains(t, ran, tc.want, "run")
			assert.NotContains(t, ran, other, "run")

			plan := detection.RunPrePlan(detection.PrePlan{Argv: tc.argv, Env: map[string]string{}, Cwd: wd})
			suggested := buildPlanSummary(plan, registeredAttestorNames(), detection.Default()).SuggestedAttestations
			assert.Contains(t, suggested, tc.want, "plan")
			assert.NotContains(t, suggested, other, "plan")
		})
	}
}

// SEMGREP_NO_JSON's suggested command keeps the program first and puts --json
// after it, or after the scan/ci subcommand, and never after a bare "--". The
// rendered command then satisfies the very check that warned, so following the
// suggestion clears the warning.
func TestSemgrepSuggestedFixRendersARunnableCommand(t *testing.T) {
	d, ok, err := detection.Default().Lookup("semgrep")
	require.NoError(t, err)
	require.True(t, ok)
	require.NotNil(t, d.Pre)
	require.Len(t, d.Pre.Warnings, 1)
	fix := d.Pre.Warnings[0].SuggestedFix
	require.NotNil(t, fix)

	for _, tc := range []struct{ argv, want []string }{
		{[]string{"semgrep", "--config", "p/python", "--sarif", "."}, []string{"semgrep", "--json", "--config", "p/python", "--sarif", "."}},
		{[]string{"semgrep", "scan", "--config", "p/python", "."}, []string{"semgrep", "scan", "--json", "--config", "p/python", "."}},
		{[]string{"semgrep", "ci"}, []string{"semgrep", "ci", "--json"}},
		{[]string{"/usr/local/bin/semgrep", "--config", "p/python", "."}, []string{"/usr/local/bin/semgrep", "--json", "--config", "p/python", "."}},
		{[]string{"semgrep", "--config", "p/python", "--", "scan"}, []string{"semgrep", "--json", "--config", "p/python", "--", "scan"}},
	} {
		ctx := &detection.EvalContext{Gate: detection.GatePre, Argv: tc.argv}
		require.NotEqual(t, detection.StateMatch, detection.Evaluate(d.Pre.WarnUnless, ctx).State, "%q must warn", tc.argv)

		got, _, _ := detection.RenderSuggestedCommand(tc.argv, fix)
		assert.Equal(t, tc.want, got, "suggested command for %q", tc.argv)
		ctx.Argv = got
		assert.Equal(t, detection.StateMatch, detection.Evaluate(d.Pre.WarnUnless, ctx).State, "the suggestion for %q must clear the warning", tc.argv)
	}
}

// For every detector the linked binary knows that run can resolve (a
// registered attestor, or a detection-only catalog entry), warned or not, run
// attaches exactly the set plan suggests. And the replacement rule applies to
// exactly the plugin detectors that declare emits_formats: such a detector
// routes to itself when its pre-gate is quiet and to its formats when it
// warned, while every other detector routes the same way warned or not, so a
// warning from trivy, go-build or any catalog entry changes nothing.
func TestEveryDetectorRoutesTheSameInRunAndPlan(t *testing.T) {
	reg := detection.Default()
	registered := registeredAttestorNames()
	all, _ := reg.LookupAll()
	require.NotEmpty(t, all)

	sorted := func(s []string) []string {
		out := append([]string{}, s...)
		sort.Strings(out)
		return out
	}
	var checked, replacing int
	for name, d := range all {
		if d == nil || (!registered[name] && !d.DetectionOnly) {
			continue
		}
		checked++
		fire := []detection.FireDecision{{Attestor: name, Gate: detection.GatePre}}
		quiet := detection.PlanResult{Fire: fire}
		warned := detection.PlanResult{Fire: fire, Warnings: []detection.Warning{{Attestor: name, Gate: detection.GatePre}}}

		for label, plan := range map[string]detection.PlanResult{"quiet": quiet, "warned": warned} {
			assert.Equal(t, sorted(suggestedRunAttestors(plan, registered, reg)),
				sorted(resolveDetectedAttestors(plan, registered, reg)),
				"%s %s: run and plan disagree", name, label)
		}

		gotQuiet := resolveDetectedAttestors(quiet, registered, reg)
		gotWarned := resolveDetectedAttestors(warned, registered, reg)
		if registered[name] && !d.DetectionOnly && len(d.EmitsFormats) > 0 {
			replacing++
			assert.Equal(t, []string{name}, gotQuiet, "%s quiet attaches itself", name)
			assert.Equal(t, d.EmitsFormats, gotWarned, "%s warned attaches its formats instead", name)
			continue
		}
		assert.Equal(t, gotQuiet, gotWarned, "%s: a warning must not change its routing", name)
	}
	assert.Greater(t, checked, 1)
	assert.GreaterOrEqual(t, replacing, 1, "semgrep is linked here, so at least one detector replaces itself")
}
