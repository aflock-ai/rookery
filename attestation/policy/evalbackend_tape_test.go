// jade:ring local

package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
)

// viewerAttestor is an attestor that holds its policy-visible JSON, as the lazily
// hydrated command-run does (evidenceindex.Viewer).
type viewerAttestor struct {
	attestation.Attestor
	view []byte
}

func (v viewerAttestor) PolicyView() []byte { return v.view }

// MarshalJSON is what the ordinary path marshals: the same bytes the view holds.
func (v viewerAttestor) MarshalJSON() ([]byte, error) { return v.view, nil }

// serialCounters pins a test to run serially. The tape tests read process-global
// counters (tapeEvaluated, tapeMaterialized) before and after an evaluation and
// require exact deltas, so another test evaluating in parallel would break them.
// testing.T.Setenv panics if the test has called t.Parallel (or a parent has), so
// this turns an accidental parallelization into a loud failure, not a flake.
func serialCounters(t *testing.T) {
	t.Helper()
	t.Setenv("CILOCK_TAPE_TESTS_SERIAL", "1")
}

func newViewer(view string) viewerAttestor {
	return viewerAttestor{attestation.NewRawAttestation("https://aflock.ai/attestations/command-run/v0.3", json.RawMessage(view)), []byte(view)}
}

func adobeBuildSet(t *testing.T) []RegoPolicy {
	t.Helper()
	pols := make([]RegoPolicy, 0, 3)
	for _, n := range []string{"build.rego", "build_trace.rego", "build_commands.rego"} {
		b, err := os.ReadFile("testdata/adobe_build/" + n)
		if err != nil {
			t.Fatal(err)
		}
		pols = append(pols, RegoPolicy{Name: n, Module: b})
	}
	return pols
}

// The tape path: with the compiled switch on and an attestor that holds its
// policy view, the build step is evaluated over a tape (no typed value, no
// decoded map, no tape materialization) and gives the verdict and the error text
// the ordinary path gives, for the honest build and every tamper.
func TestTapeFedBuildStepMatchesTheOrdinaryPath(t *testing.T) {
	serialCounters(t)
	pols := adobeBuildSet(t)
	mk := func(extra, exit string) string {
		return `{"exitcode":` + exit + `,"summary":{"captureMode":"trace"},"cmd":["mvn"],"comms":["mvn","java"],
 "paths":["/usr/bin/mvn","/usr/bin/java","/w/src/A.java","/usr/bin/curl"],"cmdlines":["mvn"],
 "digests":[{"digests":{"sha256":"aa"}},{"digests":{"sha256":"bb"}}],
 "processes":[{"processid":1,"commId":0,"execPathId":0,"cmdlineId":0},{"processid":2,"commId":1,"execPathId":1,"cmdlineId":0}` + extra + `]}`
	}
	cases := map[string]string{
		"honest": mk("", "0"), "failed": mk("", "2"),
		"unapproved": mk(`,{"processid":9,"commId":0,"execPathId":3,"cmdlineId":-1}`, "0"),
		"write":      mk(`,{"processid":9,"commId":0,"execPathId":1,"cmdlineId":0,"fileOps":{"writes":[{"path":"/w/src/A.java"}]}}`, "0"),
		"rename":     mk(`,{"processid":9,"commId":0,"execPathId":1,"cmdlineId":0,"fileOps":{"renames":[{"oldPath":"/tmp/x","newPath":"/w/src/A.java"}]}}`, "0"),
		"two digests": mk(`,{"processid":8,"commId":0,"execPathId":1,"cmdlineId":0,"openedFiles":[{"pathId":2,"digestId":0}]},`+
			`{"processid":9,"commId":0,"execPathId":1,"cmdlineId":0,"openedFiles":[{"pathId":2,"digestId":1}]}`, "0"),
	}
	for name, in := range cases {
		withCompiledSwitch(t, false)
		var off string
		offTapes := tapeEvaluated.Load()
		if err := EvaluateRegoPolicy(newViewer(in), pols); err != nil {
			off = err.Error()
		} else {
			off = "admit"
		}
		if tapeEvaluated.Load() != offTapes {
			t.Errorf("%s: the tape path ran with the compiled switch off", name)
		}
		withCompiledSwitch(t, true)
		tapes, mat := tapeEvaluated.Load(), tapeMaterialized.Load()
		var on string
		if err := EvaluateRegoPolicy(newViewer(in), pols); err != nil {
			on = err.Error()
		} else {
			on = "admit"
		}
		if off != on {
			t.Errorf("%s: ordinary %q, tape %q", name, off, on)
		}
		if tapeEvaluated.Load() != tapes+1 {
			t.Errorf("%s: the tape path did not answer exactly once", name)
		}
		if tapeMaterialized.Load() != mat {
			t.Errorf("%s: the tape was materialized into a generic value", name)
		}
		if (name == "honest") != (on == "admit") {
			// the synthetic honest build is not Adobe's real shape (cmd is mvn, java ran): it must admit
			t.Errorf("%s: verdict %q", name, on)
		}
	}
}

// An attestor without a policy view, a cross-step context, the trace observer
// and an unsupported policy all take the ordinary path, and say why.
func TestTapePathDeclines(t *testing.T) {
	withCompiledSwitch(t, true)
	set := NewPolicySet(adobeBuildSet(t))
	if ev, why := tapeInputFor(attestation.NewRawAttestation("x", json.RawMessage(`{}`)), nil, set); ev != nil || why == "" {
		t.Errorf("an attestor with no view: ev=%v why=%q", ev, why)
	}
	v := newViewer(`{"exitcode":0}`)
	if ev, why := tapeInputFor(v, []map[string]interface{}{{"build": 1}}, set); ev != nil || why == "" {
		t.Errorf("cross-step context: ev=%v why=%q", ev, why)
	}
	withHardening(t, HardeningOptions{EnforceRegoTraceUndefined: true})
	if ev, why := tapeInputFor(v, nil, set); ev != nil || why == "" {
		t.Errorf("trace observer on: ev=%v why=%q", ev, why)
	}
	withHardening(t, HardeningOptions{EnforceRegoComparableTypes: true})
	if ev, why := tapeInputFor(v, nil, set); ev != nil || why == "" {
		t.Errorf("comparison type check on: ev=%v why=%q", ev, why)
	}
	withHardening(t, HardeningOptions{})
	withInput := NewPolicySet([]RegoPolicy{{Name: "w.rego", Module: []byte("package w\n\nf { input.exitcode == 0 }\n\ndeny[m] { not f with input.exitcode as 1; m := \"x\" }\n")}})
	if ev, why := tapeInputFor(v, nil, withInput); ev != nil || why == "" {
		t.Errorf("unsupported set: ev=%v why=%q", ev, why)
	}
	if ev, why := tapeInputFor(v, nil, set); ev == nil || why != "" {
		t.Errorf("the supported case declined: %q", why)
	}
}

// A strict builtin error, a missing-field refusal and a plain deny come back from
// the tape path with the text the ordinary path gives, and the tape path ran.
func TestTapePathErrorsAndRefusesLikeTheOrdinaryPath(t *testing.T) {
	serialCounters(t)
	policies := map[string]string{
		"builtin error": "package d\n\ndeny[m] {\n\tx := 1 / input.exitcode\n\tx > 0\n\tm := \"bad\"\n}\n",
		"missing field": "package m\n\ndeny[m] {\n\tinput.nothere == 1\n\tm := \"x\"\n}\n",
		"plain deny":    "package k\n\ndeny[m] {\n\tinput.exitcode == 0\n\tm := \"failed\"\n}\n",
		"unread allow":  "package a\n\nallow {\n\tinput.exitcode == 0\n}\n\ndeny[m] {\n\tinput.exitcode == 5\n\tm := \"x\"\n}\n",
	}
	for name, src := range policies {
		pols := []RegoPolicy{{Name: "p.rego", Module: []byte(src)}}
		withCompiledSwitch(t, false)
		var off string
		if err := EvaluateRegoPolicy(newViewer(`{"exitcode":0}`), pols); err != nil {
			off = err.Error()
		}
		withCompiledSwitch(t, true)
		tapes, mat := tapeEvaluated.Load(), tapeMaterialized.Load()
		var on string
		if err := EvaluateRegoPolicy(newViewer(`{"exitcode":0}`), pols); err != nil {
			on = err.Error()
		}
		if off == "" {
			t.Errorf("%s: the ordinary path admitted, the case proves nothing", name)
		}
		if off != on {
			t.Errorf("%s: ordinary %q, tape %q", name, off, on)
		}
		if tapeEvaluated.Load() != tapes+1 {
			t.Errorf("%s: the tape path did not answer exactly once", name)
		}
		// A refusal or deny reads the tape in place; only a hand-back to topdown
		// materializes it, and then once.
		if m := tapeMaterialized.Load() - mat; m > 1 || (name != "builtin error" && m != 0) {
			t.Errorf("%s: the tape was materialized %d times", name, m)
		}
	}
}

// The tape path keeps the evaluation deadline: an expired one is a refusal with the
// code the ordinary path gives, never an admit (a drop of the timeout in
// evaluateRegoTape would let this pass through to the verdict).
func TestTapePathHonorsTheDeadline(t *testing.T) {
	serialCounters(t)
	pols := []RegoPolicy{{Name: "p.rego", Module: []byte("package k\n\ndeny[m] {\n\tinput.exitcode == 5\n\tm := \"x\"\n}\n")}}
	old := regoEvalTimeout
	regoEvalTimeout = time.Nanosecond
	t.Cleanup(func() { regoEvalTimeout = old })
	code := func(err error) string {
		var refused ErrRegoEvaluationRefused
		if errors.As(err, &refused) {
			return refused.Code
		}
		return "not a refusal: " + fmt.Sprint(err)
	}
	withCompiledSwitch(t, false)
	off := code(EvaluateRegoPolicy(newViewer(`{"exitcode":0}`), pols))
	withCompiledSwitch(t, true)
	tapes := tapeEvaluated.Load()
	on := code(EvaluateRegoPolicy(newViewer(`{"exitcode":0}`), pols))
	if off != "timeout" || on != off {
		t.Errorf("deadline: ordinary %q, tape %q (want both timeout)", off, on)
	}
	if tapeEvaluated.Load() != tapes+1 {
		t.Error("the tape path did not answer")
	}
}

// The tape path keeps the memory guard (withRegoMemoryBudget, evaluateRegoTape):
// with a tiny budget and a heap ceiling below the live heap, the watchdog cancels
// the evaluation and both paths refuse with the same memory refusal, never an
// answer. The input is large enough that the evaluation outlasts the first poll.
// Dropping the guard from evaluateRegoTape makes the tape path answer instead.
//
// This test changes process-wide state: the Go memory limit (and the poll
// interval and the budget env). It is serial (serialCounters, never t.Parallel)
// because a lowered limit would leak into any test running beside it. Cleanup
// restores the previous limit and then runs a GC, so the next test does not
// start under the GC pressure a below-live-heap limit creates.
func TestTapePathHonorsTheMemoryBudget(t *testing.T) {
	serialCounters(t)
	var sb strings.Builder
	sb.WriteString(`{"exitcode":0,"xs":[`)
	for i := 0; i < 400000; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(strconv.Itoa(i))
	}
	sb.WriteString(`]}`)
	v := newViewer(sb.String())
	pols := []RegoPolicy{{Name: "p.rego", Module: []byte("package k\n\ndeny[m] {\n\tinput.xs[_] == 999999999\n\tm := \"hit\"\n}\n")}}
	code := func(err error) string {
		var refused ErrRegoEvaluationRefused
		if errors.As(err, &refused) {
			return refused.Code
		}
		return "not a refusal: " + fmt.Sprint(err)
	}

	t.Setenv(RegoMemoryBudgetEnv, "1")
	prevPoll := regoMemoryPoll
	regoMemoryPoll = time.Millisecond
	t.Cleanup(func() { regoMemoryPoll = prevPoll })
	runtime.GC()
	live, _ := heapReading()
	prevLimit := debug.SetMemoryLimit(-1) // read without changing
	debug.SetMemoryLimit(int64(live / 2)) // ceiling = 0.85 x limit, below the live heap
	t.Cleanup(func() {
		debug.SetMemoryLimit(prevLimit)
		runtime.GC() // the next test must not start under the GC pressure this one made
	})

	withCompiledSwitch(t, false)
	off := code(EvaluateRegoPolicy(v, pols))
	withCompiledSwitch(t, true)
	tapes := tapeEvaluated.Load()
	on := code(EvaluateRegoPolicy(v, pols))
	if off != "memory" || on != "memory" {
		t.Errorf("memory guard: ordinary %q, tape %q (want both memory)", off, on)
	}
	if tapeEvaluated.Load() != tapes+1 {
		t.Error("the tape path did not answer")
	}
}
