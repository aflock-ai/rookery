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

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// The fuzz corpus is seeded from three real sources, not invented: the
// inline shapes of lazyview_diff_test.go, every .rego file the repository
// carries, and the deny bodies of the formal differential's vectors
// (formal_differential_test.go denyKinds), so the policies the Lean oracle
// reasons about are also the ones the lazy input is differenced on.

var (
	lvCorpusOnce sync.Once
	lvCorpus     []RegoPolicy
)

func lvPolicyCorpus() []RegoPolicy {
	lvCorpusOnce.Do(func() {
		names := make([]string, 0, len(lvShapes))
		for n := range lvShapes {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			lvCorpus = append(lvCorpus, RegoPolicy{Name: "shape:" + n, Module: []byte(lvShapes[n])})
		}
		for _, k := range denyKinds {
			lvCorpus = append(lvCorpus, RegoPolicy{Name: "formal:" + k.name, Module: []byte("package p\n\n" + k.body + "\n")})
		}
		lvCorpus = append(lvCorpus, lvRepoPolicies()...)
	})
	return lvCorpus
}

// FuzzPageFaultEval differences the lazy input against the eager one over a
// seeded policy corpus and attacker-controlled attestor JSON. pol and inp pick
// the policy and the input shape; body is spliced in as an attestor body (the
// part a signer controls).
func FuzzPageFaultEval(f *testing.F) {
	// Every member of every body is a placeholder for the whole run.
	savedThreshold := lazyViewThreshold
	lazyViewThreshold = 0
	f.Cleanup(func() { lazyViewThreshold = savedThreshold })
	fixtures := lvInputs(f)
	fixtureNames := make([]string, 0, len(fixtures))
	for k := range fixtures {
		fixtureNames = append(fixtureNames, k)
	}
	sort.Strings(fixtureNames)
	for i := 0; i < 40; i++ {
		f.Add(uint8(i), uint8(i), []byte(`{"stdout":"Successfully built 0123456789ab","exitcode":0,"processes":[{"pid":1}],"ref":1,"reftype":"branch","n":12345678901234567890}`))
	}
	for _, seed := range []string{`null`, `[]`, `{}`, `{"a":{"b":[1,2,3]},"stdout":"x"}`, `{"stdout":"\u0000 <>&"}`, `{"a":1,"a":{"b":2}}`, `"s"`, `{"n":1e309,"m":-0}`} {
		f.Add(uint8(1), uint8(2), []byte(seed))
	}
	f.Fuzz(func(t *testing.T, pol, inp uint8, body []byte) {
		if !json.Valid(body) {
			return
		}
		corpus := lvPolicyCorpus()
		pols := []RegoPolicy{corpus[int(pol)%len(corpus)]}

		var in [2]interface{}
		switch inp % 3 {
		case 0: // the input is the attestor body itself
			ev, err := decodeJSONValue(body)
			if err != nil {
				return
			}
			lv, err := lazyBodyValue(body, nil)
			if err != nil {
				return
			}
			in = [2]interface{}{ev, lv}
		case 1: // a dependency step carries the body as a raw attestor
			results := map[string]StepResult{"build": {Passed: []PassedCollection{lvPassed("a", "build",
				[]attestation.CollectionAttestation{lvRaw(lvV02, string(body)), lvRaw("image", `{"id":"sha256:abc"}`)})}}}
			eager, lazy, eerr, lerr := lvBuild(t, []string{"build"}, results, nil)
			if (eerr == nil) != (lerr == nil) {
				t.Fatalf("context error differs: eager %v lazy %v", eerr, lerr)
			}
			if eerr != nil {
				return
			}
			attestor := map[string]interface{}{"ref": json.Number("1")}
			in = [2]interface{}{lvWrap(attestor, eager), lvWrap(attestor, lazy)}
		default: // the fixed scenarios
			in = fixtures[fixtureNames[int(pol)%len(fixtureNames)]]
		}
		lvCompareOne(t, pols, in)
	})
}

// lvRepoPolicies reads every .rego file the monorepo carries; nothing outside it.
func lvRepoPolicies() []RegoPolicy {
	root, err := filepath.Abs("../../../..")
	if err != nil {
		return nil
	}
	if _, err := os.Stat(filepath.Join(root, "deploy", "dist", "rego")); err != nil {
		return nil
	}
	var out []RegoPolicy
	for _, dir := range []string{"deploy", "kb/sim/policy", "bootstrap", "compliance", "judge-api/internal/bootstrapassets", "judge-api/pkg/pillarpolicy"} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".rego") || strings.Contains(p, "node_modules") {
				return nil //nolint:nilerr // unreadable entries are skipped
			}
			if src, rerr := os.ReadFile(p); rerr == nil {
				rel, _ := filepath.Rel(root, p)
				out = append(out, RegoPolicy{Name: rel, Module: src})
			}
			return nil
		})
	}
	return out
}
