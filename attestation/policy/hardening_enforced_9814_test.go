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
	"reflect"
	"testing"
)

// EnforcedHardening is the one definition of "fully enforced" that every
// embedder (the cilock CLI, Judge's in-process verifier) installs. A new
// HardeningOptions field that is not turned on here would silently leave both
// of them warn-only, so check every field by reflection rather than by name.
//
// pendingReplay names the flags that ship off and stay out of EnforcedHardening
// until a replay of past verifications shows what they would refuse. Each entry
// leaves on its own decision; it is never a place to park a flag by default.
var pendingReplay = map[string]string{
	// Under maxAge or notBefore it refuses every raw/KMS-key signer and every
	// certificate issued before the bound. A VSA replay of past verifications
	// decides when it joins EnforcedHardening.
	"EnforceTimestampSignerFreshness": "VSA replay",
	// Refuses admits that rest on a mixed-type ordering comparison; a VSA
	// replay shows how many past admits that is.
	"EnforceRegoComparableTypes": "VSA replay",
	// Refuses every policy that does not declare its keys' algorithms, which
	// is every policy written before #24617.
	"RequireDeclaredAlgorithms": "policies declare algorithms first",

	// Swaps the syntactic missing-field check for an observer on the engine's
	// own evaluation (docs/design/planned/rego-trace-undefined.md). The replay
	// found no flip on the one tenant corpus, which exercises one policy
	// shape, so a wider replay decides when it joins.
	"EnforceRegoTraceUndefined": "VSA replay",
}

func TestEnforcedHardeningEnablesEveryFlag(t *testing.T) {
	v := reflect.ValueOf(EnforcedHardening())
	for i := 0; i < v.NumField(); i++ {
		f := v.Type().Field(i)
		if f.Type.Kind() != reflect.Bool {
			t.Fatalf("HardeningOptions.%s is %s; teach this test and EnforcedHardening what enforced means for it", f.Name, f.Type)
		}
		if _, pending := pendingReplay[f.Name]; pending {
			if v.Field(i).Bool() {
				t.Errorf("EnforcedHardening turns on %s, which is pending a replay; drop it from pendingReplay in the same change", f.Name)
			}
			continue
		}
		if !v.Field(i).Bool() {
			t.Errorf("EnforcedHardening leaves %s off", f.Name)
		}
	}
	for name := range pendingReplay {
		if _, ok := v.Type().FieldByName(name); !ok {
			t.Errorf("pendingReplay names %s, which HardeningOptions does not have", name)
		}
	}
	if v.NumField() == 0 {
		t.Fatal("HardeningOptions has no fields")
	}
}
