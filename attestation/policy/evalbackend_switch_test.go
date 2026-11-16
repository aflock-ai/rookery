// jade:ring local

package policy

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

func withCompiledSwitch(t *testing.T, on bool) {
	t.Helper()
	prev := compiledEvalEnabled.Load()
	compiledEvalEnabled.Store(on)
	t.Cleanup(func() { compiledEvalEnabled.Store(prev) })
}

func evalVerdict(t *testing.T, pols []RegoPolicy, in string) string {
	t.Helper()
	att := attestation.NewRawAttestation("https://aflock.ai/attestations/command-run/v0.3", json.RawMessage(in))
	if err := EvaluateRegoPolicy(att, pols); err != nil {
		return err.Error()
	}
	return "admit"
}

// The switch changes which engine answers, never the answer: through the real
// entry (EvaluateRegoPolicy), the Adobe build step and a policy the compiled
// backend does not support give the same verdict and the same error text with
// it on and off, and the compiled router is chosen only where it can run.
func TestCompiledSwitchKeepsEveryVerdict(t *testing.T) {
	build := make([]RegoPolicy, 0, 3)
	for _, n := range []string{"build.rego", "build_trace.rego", "build_commands.rego"} {
		b, err := os.ReadFile("testdata/adobe_build/" + n)
		if err != nil {
			t.Fatal(err)
		}
		build = append(build, RegoPolicy{Name: n, Module: b})
	}
	withInput := []RegoPolicy{{Name: "w.rego", Module: []byte("package w\n\nf { input.exitcode == 0 }\n\ndeny[m] { not f with input.exitcode as 1; m := \"x\" }\n")}}
	mk := func(extra, exit string) string {
		return `{"exitcode":` + exit + `,"summary":{"captureMode":"trace"},"cmd":["mvn"],"comms":["mvn","java"],
 "paths":["/usr/bin/mvn","/usr/bin/java","/w/src/A.java","/usr/bin/curl"],"cmdlines":["mvn"],
 "digests":[{"digests":{"sha256":"aa"}},{"digests":{"sha256":"bb"}}],
 "processes":[{"processid":1,"commId":0,"execPathId":0,"cmdlineId":0},{"processid":2,"commId":1,"execPathId":1,"cmdlineId":0}` + extra + `]}`
	}
	cases := []string{
		mk("", "0"), mk("", "2"),
		mk(`,{"processid":9,"commId":0,"execPathId":3,"cmdlineId":-1}`, "0"),
		mk(`,{"processid":9,"commId":0,"execPathId":1,"cmdlineId":0,"fileOps":{"writes":[{"path":"/w/src/A.java"}]}}`, "0"),
		mk(`,{"processid":8,"commId":0,"execPathId":1,"cmdlineId":0,"openedFiles":[{"pathId":2,"digestId":0}]},{"processid":9,"commId":0,"execPathId":1,"cmdlineId":0,"openedFiles":[{"pathId":2,"digestId":1}]}`, "0"),
		`{"exitcode":0}`, `{}`,
	}
	for _, set := range [][]RegoPolicy{build, withInput} {
		for i, in := range cases {
			withCompiledSwitch(t, false)
			off := evalVerdict(t, set, in)
			withCompiledSwitch(t, true)
			before := compiledChosen.Load()
			on := evalVerdict(t, set, in)
			if off != on {
				t.Errorf("set %s case %d: switch off %q, on %q", set[0].Name, i, off, on)
			}
			used := compiledChosen.Load() != before
			if set[0].Name == "w.rego" && used {
				t.Errorf("a `with input` policy was routed to the compiled backend")
			}
			if set[0].Name == "build.rego" && !used {
				t.Errorf("case %d: the Adobe build step never reached the compiled backend", i)
			}
		}
	}
}

// The two switches compose per evaluation. A step with no cross-step context
// (Adobe's build step) is compiled whenever the compiled switch is on, even
// with page-fault input on. A step whose cross-step context holds page-fault
// placeholders (the push step) stays lazy. Pinned for every combination, with
// the verdict equal across all of them.
func TestSwitchesComposePerEvaluation(t *testing.T) {
	buildPols := []RegoPolicy{{Name: "build.rego", Module: []byte("package b\n\ndeny[m] { input.exitcode != 0; m := \"failed\" }\n")}}
	pushPols := []RegoPolicy{{Name: "push.rego", Module: []byte("package pu\n\ndeny[m] { input.steps.build.x != 1; m := \"bad build\" }\n")}}
	type combo struct{ compiled, lazy bool }
	// want[kind][combo] is "compiled", "lazy" or "topdown".
	want := map[string]map[combo]string{
		"build": {{false, false}: "topdown", {false, true}: "lazy", {true, false}: "compiled", {true, true}: "compiled"},
		"push":  {{false, false}: "topdown", {false, true}: "lazy", {true, false}: "compiled", {true, true}: "lazy"},
	}
	prevLazy := lazyInputEnabled.Load()
	t.Cleanup(func() { lazyInputEnabled.Store(prevLazy) })
	for kind, byCombo := range want {
		verdicts := map[string]bool{}
		for c, expect := range byCombo {
			withCompiledSwitch(t, c.compiled)
			lazyInputEnabled.Store(c.lazy)
			cb, lz := compiledChosen.Load(), lazyChosen.Load()
			var err error
			if kind == "build" {
				att := attestation.NewRawAttestation("https://aflock.ai/attestations/command-run/v0.3", json.RawMessage(`{"exitcode":2}`))
				err = EvaluateRegoPolicy(att, buildPols)
			} else {
				var body interface{} = map[string]interface{}{"x": json.Number("2")}
				if c.lazy {
					body = newLazyBody([]byte(`{"x":2}`), nil)
				}
				att := attestation.NewRawAttestation("https://aflock.ai/attestations/command-run/v0.3", json.RawMessage(`{}`))
				err = EvaluateRegoPolicy(att, pushPols, map[string]interface{}{"build": body})
			}
			got := "topdown"
			switch {
			case compiledChosen.Load() != cb:
				got = "compiled"
			case lazyChosen.Load() != lz:
				got = "lazy"
			}
			if got != expect {
				t.Errorf("%s compiled=%v lazy=%v: ran on %s, pinned %s", kind, c.compiled, c.lazy, got, expect)
			}
			if err == nil {
				t.Errorf("%s compiled=%v lazy=%v: the failing build was admitted", kind, c.compiled, c.lazy)
			} else {
				verdicts[err.Error()] = true
			}
		}
		if len(verdicts) != 1 {
			t.Errorf("%s: the verdict depends on the switches: %v", kind, verdicts)
		}
	}
}

// Off is the default: nothing here may reach the compiled backend.
func TestCompiledSwitchDefaultsOff(t *testing.T) {
	withCompiledSwitch(t, false)
	before := compiledChosen.Load()
	pols := []RegoPolicy{{Name: "p.rego", Module: []byte("package p\n\ndeny[m] { input.exitcode != 0; m := \"x\" }\n")}}
	_ = evalVerdict(t, pols, `{"exitcode":1}`)
	if compiledChosen.Load() != before {
		t.Error("the compiled router was chosen with the switch off")
	}
}

// The debug line names the backend that answered and why the compiled one did
// not: bench reads it to prove which path ran.
func TestRouteReasonNamesWhyAndWhatDeclined(t *testing.T) {
	if got := routeReason("", RouteTrace{Backend: "compiled"}); got != "ok" {
		t.Errorf("clean compiled route: %q", got)
	}
	got := routeReason("compiled switch off", RouteTrace{Backend: "topdown", Declined: []string{"compiled: unsupported policy set"}})
	for _, want := range []string{"compiled switch off", "compiled: unsupported policy set"} {
		if !strings.Contains(got, want) {
			t.Errorf("reason %q lacks %q", got, want)
		}
	}
}
