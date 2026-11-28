// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package detection

import "testing"

// The traced leaf answers whether the run that asked for the plan traces its
// command (cilock run --trace). It reads only PrePlan.Traced: argv, env and the
// working directory cannot make it fire.
func TestTracedLeafReadsOnlyTheRunsTraceFlag(t *testing.T) {
	reg := NewRegistry()
	reg.Register("on-trace", []byte(`
apiVersion: cilock.detection/v0.1
name: on-trace
pre:
  match:
    traced: true
`))
	reg.Register("off-trace", []byte(`
apiVersion: cilock.detection/v0.1
name: off-trace
pre:
  match:
    traced: false
`))
	fired := func(p PrePlan) map[string]bool {
		out := map[string]bool{}
		for _, f := range RunPrePlanWith(reg, p).Fire {
			out[f.Attestor] = true
		}
		return out
	}
	argv := []string{"cilock", "run", "--trace", "--", "go", "build"}
	env := map[string]string{"CILOCK_TRACE": "1", "CILOCK_TRACE_MODE": "ebpf"}

	got := fired(PrePlan{Argv: argv, Env: env, Traced: true})
	if !got["on-trace"] || got["off-trace"] {
		t.Fatalf("traced run: fired %v, want on-trace only", got)
	}
	got = fired(PrePlan{Argv: argv, Env: env})
	if got["on-trace"] || !got["off-trace"] {
		t.Fatalf("untraced run (trace-looking argv and env): fired %v, want off-trace only", got)
	}

	plan := RunPrePlanWith(reg, PrePlan{Argv: argv, Traced: true})
	if !plan.Inputs.Traced {
		t.Fatalf("the plan's input snapshot must record that the run traced: %+v", plan.Inputs)
	}
	for _, f := range plan.Fire {
		if f.Attestor == "on-trace" && f.MatchedRule != "traced:true" {
			t.Fatalf("audit rule = %q, want traced:true", f.MatchedRule)
		}
	}
}

// traced composes like any other pre-gate leaf, and the validator rejects a
// node that sets it beside another leaf.
func TestTracedLeafComposesAndValidates(t *testing.T) {
	d, err := ParseDetectorYAML([]byte(`
apiVersion: cilock.detection/v0.1
name: x
pre:
  match:
    any_of:
      - env_set: X_ON
      - traced: true
`))
	if err != nil {
		t.Fatalf("any_of with traced: %v", err)
	}
	pred := d.Pre.Match
	for _, c := range []struct {
		env    map[string]string
		traced bool
		want   PredicateState
	}{
		{nil, false, StateNoMatch},
		{nil, true, StateMatch},
		{map[string]string{"X_ON": ""}, false, StateMatch},
	} {
		ctx := newPreEvalContext(PrePlan{Env: c.env, Traced: c.traced})
		if r := Evaluate(pred, ctx); r.State != c.want {
			t.Errorf("env=%v traced=%v: %v (%s), want %v", c.env, c.traced, r.State, r.Rule, c.want)
		}
	}
	if _, err := ParseDetectorYAML([]byte(`
apiVersion: cilock.detection/v0.1
name: x
pre:
  match:
    traced: true
    env_set: X_ON
`)); err == nil {
		t.Fatal("traced beside env_set in one node must be rejected")
	}
}

// A post-gate plan never carries the run's trace flag, so the validator
// refuses traced there rather than let it answer false.
func TestTracedLeafIsPreGateOnly(t *testing.T) {
	_, err := ParseDetectorYAML([]byte(`
apiVersion: cilock.detection/v0.1
name: x
post:
  match:
    traced: true
`))
	if err == nil {
		t.Fatal("traced in a post gate must be rejected")
	}
}
