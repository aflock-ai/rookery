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

package policy

// Eager-vs-lazy differential on MUTATED evidence. Every place the lazy build
// skips work the eager build does (companion checks, the ambiguity refusal,
// conflict detection, renamed spellings, tsaTime, the strict probe) is a
// fail-open risk, so each mutation below is built both ways, with the switch off
// and on, and the context, the ambiguity refusal and the verdict class must
// match. A fault injected into a placeholder must never admit.

import (
	"encoding/json"
	"fmt"
	"sort"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/open-policy-agent/opa/ast"
	"github.com/stretchr/testify/require"
)

type lvMutation struct {
	name  string
	atts  func(d1, d2 string, light bool) []attestation.CollectionAttestation
	comps func(b1, b2 []byte, d1, d2 string) map[string][]byte // retained companions by digest
}

func lvMutations() []lvMutation {
	both := func(b1, b2 []byte, d1, d2 string) map[string][]byte { return map[string][]byte{d1: b1, d2: b2} }
	only1 := func(b1, b2 []byte, d1, d2 string) map[string][]byte { return map[string][]byte{d1: b1} }
	return []lvMutation{
		{"honest", func(d1, d2 string, l bool) []attestation.CollectionAttestation {
			return []attestation.CollectionAttestation{lvSkelAtt(d1, l, ""), lvRaw("image", `{"id":"x"}`)}
		}, only1},
		{"companion missing", func(d1, d2 string, l bool) []attestation.CollectionAttestation {
			return []attestation.CollectionAttestation{lvSkelAtt(d1, l, ""), lvRaw("image", `{"id":"x"}`)}
		}, func(b1, b2 []byte, d1, d2 string) map[string][]byte { return nil }},
		{"companion corrupt", func(d1, d2 string, l bool) []attestation.CollectionAttestation {
			return []attestation.CollectionAttestation{lvSkelAtt(d1, l, ""), lvRaw("image", `{"id":"x"}`)}
		}, func(b1, b2 []byte, d1, d2 string) map[string][]byte {
			bad := append([]byte(nil), b1...)
			bad[len(bad)/2] ^= 0xff
			return map[string][]byte{d1: bad}
		}},
		{"companion of another run under the signed digest", func(d1, d2 string, l bool) []attestation.CollectionAttestation {
			return []attestation.CollectionAttestation{lvSkelAtt(d1, l, ""), lvRaw("image", `{"id":"x"}`)}
		}, func(b1, b2 []byte, d1, d2 string) map[string][]byte { return map[string][]byte{d1: b2} }},
		{"skeleton hydration refused", func(d1, d2 string, l bool) []attestation.CollectionAttestation {
			return []attestation.CollectionAttestation{{Type: lvV03, Attestation: &lvSkeleton{Digest: d1, Fail: true}}, lvRaw("image", `{"id":"x"}`)}
		}, only1},
		{"two different skeletons (ambiguous)", func(d1, d2 string, l bool) []attestation.CollectionAttestation {
			return []attestation.CollectionAttestation{lvSkelAtt(d1, l, ""), lvSkelAtt(d2, l, ""), lvRaw("image", `{"id":"x"}`)}
		}, both},
		{"same skeleton twice", func(d1, d2 string, l bool) []attestation.CollectionAttestation {
			return []attestation.CollectionAttestation{lvSkelAtt(d1, l, ""), lvSkelAtt(d1, l, "")}
		}, only1},
		{"duplicate different images (ambiguous)", func(d1, d2 string, l bool) []attestation.CollectionAttestation {
			return []attestation.CollectionAttestation{lvSkelAtt(d1, l, ""), lvRaw("image", `{"id":"x"}`), lvRaw("image", `{"id":"y"}`)}
		}, only1},
		{"raw v0.2 body beside an equal skeleton", func(d1, d2 string, l bool) []attestation.CollectionAttestation {
			return []attestation.CollectionAttestation{lvSkelAtt(d1, l, ""), lvRaw(lvV02, `{"exitcode":0,"stdout":"raw"}`)}
		}, only1},
		{"skeleton with forged claims field", func(d1, d2 string, l bool) []attestation.CollectionAttestation {
			return []attestation.CollectionAttestation{lvSkelAtt(d1, l, `{"stdout":"forged"}`), lvRaw("image", `{"id":"x"}`)}
		}, only1},
	}
}

var lvNeeds = map[string]func() *stepsNeed{
	"nil (everything)": func() *stepsNeed { return nil },
	"image only": func() *stepsNeed {
		return analyzeStepsNeed([]RegoPolicy{{Name: "p", Module: []byte("package p\ndeny[m] { input.steps.build.image.id == \"q\"; m := \"q\" }\n")}})
	},
	"v0.2 stdout only": func() *stepsNeed {
		return analyzeStepsNeed([]RegoPolicy{{Name: "p", Module: []byte("package p\ndeny[m] { input.steps.build[\"" + lvV02 + "\"].stdout == \"q\"; m := \"q\" }\n")}})
	},
	"collections only": func() *stepsNeed {
		return analyzeStepsNeed([]RegoPolicy{{Name: "p", Module: []byte("package p\ndeny[m] { input.steps.build.collections[_].attestations.image.id == \"q\"; m := \"q\" }\n")}})
	},
}

var lvVerdictPolicies = []string{
	// reads the light claims
	"package p\ndeny[m] { input.steps.build[\"" + lvV02 + "\"].stdout != \"out\"; m := \"stdout\" }\n",
	// reads the heavy trace
	"package p\ndeny[m] { input.steps.build[\"" + lvV02 + "\"].processes[_].pid == 1005; m := \"pid\" }\n",
	// reads the image through both views
	"package p\ndeny[m] { input.steps.build.image.id != \"x\"; m := \"legacy\" }\ndeny[m] { input.steps.build.collections[_].attestations.image.id != \"x\"; m := \"coll\" }\n",
	// a missing field the strict probe must report
	"package p\ndeny[m] { input.steps.build[\"" + lvV02 + "\"].nosuch == 1; m := \"x\" }\n",
}

func lvVerdict(err error) string {
	switch {
	case err == nil:
		return "pass"
	case evaluationRefusal(err) != nil:
		return "refused: " + err.Error()
	}
	return "error: " + err.Error()
}

func TestPageFaultMutatedEvidenceMatchesEager(t *testing.T) {
	saved := lazyViewThreshold
	lazyViewThreshold = 1 << 10
	defer func() { lazyViewThreshold = saved; lazyInputEnabled.Store(false) }()
	b1, d1 := lvCompanion(60, "out")
	b2, d2 := lvCompanion(61, "out2")

	needNames := make([]string, 0, len(lvNeeds))
	for n := range lvNeeds {
		needNames = append(needNames, n)
	}
	sort.Strings(needNames)
	for _, mu := range lvMutations() {
		for _, light := range []bool{true, false} {
			for _, nn := range needNames {
				t.Run(fmt.Sprintf("%s/light=%v/%s", mu.name, light, nn), func(t *testing.T) {
					mk := func() map[string]StepResult {
						pc := lvPassed("a", "build", mu.atts(d1, d2, light))
						if c := mu.comps(b1, b2, d1, d2); c != nil {
							pc.traces = forgeVerifiedTraces(c)
						}
						pc2 := lvPassed("b", "build", []attestation.CollectionAttestation{lvRaw("image", `{"id":"z"}`)})
						return map[string]StepResult{"build": {Passed: []PassedCollection{pc, pc2}}}
					}
					run := func(on bool) (map[string]interface{}, error) {
						lazyInputEnabled.Store(on)
						defer lazyInputEnabled.Store(false)
						return buildStepContextNeeded([]string{"build"}, mk(), lvNeeds[nn]())
					}
					eager, eerr := run(false)
					lazy, lerr := run(true)
					require.Equal(t, eerr == nil, lerr == nil, "ambiguity refusal differs: eager %v lazy %v", eerr, lerr)
					if eerr != nil {
						require.Equal(t, eerr.Error(), lerr.Error())
						return
					}
					require.Zero(t, ast.Compare(lvStrict(t, eager), lvStrict(t, lazy)), "context differs\n eager %s\n lazy  %s", lvJSON(t, lvStrict(t, eager)), lvJSON(t, lvStrict(t, lazy)))

					for i, mod := range lvVerdictPolicies {
						pols := []RegoPolicy{{Name: fmt.Sprintf("v%d", i), Module: []byte(mod)}}
						lazyInputEnabled.Store(false)
						want := lvVerdict(EvaluateRegoPolicy(attestation.NewRawAttestation("x", json.RawMessage(`{}`)), pols, eager))
						lazyInputEnabled.Store(true)
						got := lvVerdict(EvaluateRegoPolicy(attestation.NewRawAttestation("x", json.RawMessage(`{}`)), pols, lazy))
						lazyInputEnabled.Store(false)
						require.Equal(t, want, got, "policy %d", i)
					}
				})
			}
		}
	}
}

// tsaTime is a verifier-derived field of the collection entry; the lazy entry
// must carry the same one.
func TestPageFaultCollectionEntryKeepsTheVerifiedTime(t *testing.T) {
	b1, d1 := lvCompanion(5, "out")
	pc := lvPassed("a", "build", []attestation.CollectionAttestation{lvSkelAtt(d1, true, "")}, b1)
	results := map[string]StepResult{"build": {Passed: []PassedCollection{pc}}}
	eager, lazy, eerr, lerr := lvBuild(t, []string{"build"}, results, nil)
	require.NoError(t, eerr)
	require.NoError(t, lerr)
	require.Zero(t, ast.Compare(lvStrict(t, eager), lvStrict(t, lazy)))
}

// A fault injected into a placeholder, through the real evaluator, never admits:
// the first production (the context build) succeeds and every later one fails.
func TestPageFaultInjectedFaultNeverAdmits(t *testing.T) {
	saved := lazyViewThreshold
	lazyViewThreshold = 1 << 10
	defer func() { lazyViewThreshold = saved; lazyInputEnabled.Store(false) }()
	body, d := lvCompanion(60, "out")
	calls := 0
	sk := &lvSkeletonLight{lvSkeleton: lvSkeleton{Digest: d}, SecondCallErr: true, calls: &calls}
	results := map[string]StepResult{"build": {Passed: []PassedCollection{
		lvPassed("a", "build", []attestation.CollectionAttestation{{Type: lvV03, Attestation: sk}}, body)}}}
	lazyInputEnabled.Store(true)
	ctx, err := buildStepContextNeeded([]string{"build"}, results, nil)
	require.NoError(t, err)

	for name, mod := range map[string]string{
		"deny reads the heavy member": "package p\ndeny[m] { input.steps.build[\"" + lvV02 + "\"].processes[_].pid == 1; m := \"x\" }\n",
		// The deny short-circuits on exitcode; only the strict probe's static read
		// reaches the heavy member (a negation inside a comprehension).
		"static read reaches the heavy member": "package p\nf(v) { not is_array(input.steps.build[\"" + lvV02 + "\"].paths) }\ndeny[m] { input.steps.build[\"" + lvV02 + "\"].exitcode != 0; f(1); m := \"x\" }\n",
	} {
		t.Run(name, func(t *testing.T) {
			calls = 1 // the context build already produced once
			err := EvaluateRegoPolicy(attestation.NewRawAttestation("x", json.RawMessage(`{}`)), []RegoPolicy{{Name: "p", Module: []byte(mod)}}, ctx)
			require.Error(t, err, "a failed fault must never admit")
			require.Contains(t, err.Error(), "page fault", "the refusal must be the fault, not another error")
		})
	}
}
