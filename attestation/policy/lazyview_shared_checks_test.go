// jade:ring local

package policy

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// The lazy input is a backend/input variant of one evaluation, not a second
// pipeline: every check the router applies around a backend (the
// duplicate-package hardening before, the missing-field probe and the trace
// observer after) must hold with the switch on exactly as with it off. Each
// Hardening() flag that changes a rego evaluation is run both ways.

func lazyEvalVerdict(t *testing.T, on bool, h HardeningOptions, policies []RegoPolicy) string {
	t.Helper()
	withHardening(t, h)
	lazyInputEnabled.Store(on)
	defer lazyInputEnabled.Store(false)
	err := EvaluateRegoPolicy(attestation.NewRawAttestation("x", json.RawMessage(`{"a":1,"vulns":[{"id":"a","sev":"low"},{"id":"b"}]}`)), policies)
	if err == nil {
		return "pass"
	}
	return "refused: " + err.Error()
}

func TestLazyEvaluationRunsEveryRouterCheck(t *testing.T) {
	// two modules in one package: RejectDuplicateRegoPackage refuses the set
	dup := []RegoPolicy{
		{Name: "a", Module: []byte("package same\ndeny[m] { input.a == 2; m := \"a\" }\n")},
		{Name: "b", Module: []byte("package same\ndeny[m] { input.a == 3; m := \"b\" }\n")},
	}
	// an admit that rests on a read of a missing field: the missing-field probe refuses it
	missing := []RegoPolicy{{Name: "m", Module: []byte("package p\ndeny[m] { input.nosuch == 1; m := \"x\" }\n")}}
	// a missing read in a helper the probe check does not follow, which only the
	// trace observer refuses (the case #20109 fixed for the lazy path)
	helper := []RegoPolicy{{Name: "h", Module: []byte("package p\ndeny[msg] { nonlow; msg := \"non-low\" }\nnonlow { v := input.vulns[_]; v.sev != \"low\" }\n")}}

	cases := []struct {
		name     string
		h        HardeningOptions
		policies []RegoPolicy
		want     bool // refused
	}{
		{"duplicate package, hardening off", HardeningOptions{}, dup, false},
		{"duplicate package, hardening on", HardeningOptions{RejectDuplicateRegoPackage: true}, dup, true},
		{"missing field", HardeningOptions{}, missing, true},
		{"helper read, observer off", HardeningOptions{}, helper, false},
		{"helper read, observer on", HardeningOptions{EnforceRegoTraceUndefined: true}, helper, true},
		{"enforced set", EnforcedHardening(), dup, true},
		{"enforced set plus observer", func() HardeningOptions { h := EnforcedHardening(); h.EnforceRegoTraceUndefined = true; return h }(), helper, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eager := lazyEvalVerdict(t, false, tc.h, tc.policies)
			lazy := lazyEvalVerdict(t, true, tc.h, tc.policies)
			require.Equal(t, eager, lazy, "the lazy input must reach the verdict the eager input reaches")
			// The matrix is only worth anything if a case can refuse: pin the
			// verdicts the checks must produce, so a check that stops firing in
			// both paths cannot pass by agreeing with itself.
			require.Equal(t, tc.want, strings.HasPrefix(eager, "refused"), "eager verdict %q", eager)
		})
	}
}

// The lazy input must not grow a second pipeline. These are the only non-test
// call sites of the individual evaluation checks; every one is either inside
// the shared entry (Router.Eval and its backends, evalbackend.go) or a
// deliberate variant named here with the test that holds it to the shared
// behaviour. A new direct call elsewhere (a new input shape, a new backend that
// calls a check itself) fails this test: route it through the router, or add
// it here with the reason and a differential like
// TestLazyEvaluationRunsEveryRouterCheck.
var evaluationCheckCallers = map[string]string{
	"evalbackend.go:evaluateRegoInput":        "topdownBackend.Eval, the shared entry's backend",
	"evalbackend.go:refuseUndefinedReads":     "sharedAdmitChecks, the router's admit checks",
	"evalbackend.go:refuseUndefinedDenyReads": "topdownProbe, the compiled backend's own fallback for the probe when its interpreter cannot answer; held to the router's checks by TestHardeningFlagsTimesBackends (compiled router vs topdown router, every flag, pinned verdicts)",
	"lazyview_eval.go:evaluateRegoInput":      "the lazy deny pass, held to the router's checks by TestLazyEvaluationRunsEveryRouterCheck. It skips Router.Eval's rejectDuplicatePackages (evalbackend.go) and relies on the second copy of that check inside evaluateRegoInput (rego.go): removing the 'redundant' one must fail this matrix",
	"lazyview_eval.go:refuseUndefinedReads":   "the lazy admit probe; held to the router's checks by TestLazyEvaluationRunsEveryRouterCheck",
	"regolint.go:evaluateRegoInput":           "ProbeRegoEmptyPredicate, the lint probe, deliberately the verifier's own evaluator",
	"regotrace.go:refuseUndefinedDenyReads":   "inside refuseUndefinedReads, the probe plus the observer",
}

func TestEvaluationChecksAreCalledOnlyFromTheSharedEntryOrANamedVariant(t *testing.T) {
	watched := map[string]bool{"evaluateRegoInput": true, "refuseUndefinedReads": true, "refuseUndefinedDenyReads": true}
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	found := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		tree, err := parser.ParseFile(token.NewFileSet(), f, src, 0)
		require.NoError(t, err)
		ast.Inspect(tree, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && watched[id.Name] {
					found[f+":"+id.Name] = true
				}
			}
			return true
		})
	}
	var unexpected, stale []string
	for k := range found {
		if _, ok := evaluationCheckCallers[k]; !ok {
			unexpected = append(unexpected, k)
		}
	}
	for k := range evaluationCheckCallers {
		if !found[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(unexpected)
	sort.Strings(stale)
	require.Empty(t, unexpected, "a rego evaluation check is called outside the shared entry: route it through the Router, or list it in evaluationCheckCallers with the reason and a differential")
	require.Empty(t, stale, "evaluationCheckCallers lists a call that no longer exists; drop the entry")
}
