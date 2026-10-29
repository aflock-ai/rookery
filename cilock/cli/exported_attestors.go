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

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/cilock/internal/exportedtypes"
)

// exportedAttestorTypes is the registry read. A variable so this package's
// tests can name an exporter without importing its plugin, which would add
// its flags to the CLI surface snapshots.
var exportedAttestorTypes = exportedtypes.Types

type exportedStepAttestation struct {
	Step string
	Type string
	Kind exportedtypes.Kind
}

func (e exportedStepAttestation) warning() string {
	return fmt.Sprintf("Step '%s': %s", e.Step, exportedtypes.Fix(e.Type, e.Kind))
}

// exportedStepAttestations lists, sorted by step then type, the step
// attestations of a policy that belong to an attestor that exports
// (testifysec/judge#15933). Input it cannot read yields nil; validate reports
// the decode error itself.
func exportedStepAttestations(policyJSON []byte) []exportedStepAttestation {
	var doc struct {
		Steps map[string]struct {
			Attestations []struct {
				Type string `json:"type"`
			} `json:"attestations"`
		} `json:"steps"`
	}
	if json.Unmarshal(policyJSON, &doc) != nil {
		return nil
	}
	kinds := exportedAttestorTypes()
	var out []exportedStepAttestation
	for step, s := range doc.Steps {
		for _, a := range s.Attestations {
			if k := exportedtypes.Lookup(kinds, a.Type); k != exportedtypes.Never {
				out = append(out, exportedStepAttestation{Step: step, Type: a.Type, Kind: k})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Step != out[j].Step {
			return out[i].Step < out[j].Step
		}
		return out[i].Type < out[j].Type
	})
	return out
}

// exportedTypeHint returns a hint line for every exported type that an
// ErrIneligibleCollections in verifyErr or in a step rejection reports
// missing, or "" when none is.
func exportedTypeHint(verifyErr error, steps map[string]policy.StepResult) string {
	reasons := []error{verifyErr}
	for _, result := range steps {
		for _, rejected := range result.Rejected {
			reasons = append(reasons, rejected.Reason)
		}
	}
	kinds := exportedAttestorTypes()
	seen := map[string]bool{}
	var hints []string
	for _, reason := range reasons {
		var ineligible policy.ErrIneligibleCollections
		if reason == nil || !errors.As(reason, &ineligible) {
			continue
		}
		for _, c := range ineligible.Collections {
			for _, typ := range c.MissingAttestations {
				if k := exportedtypes.Lookup(kinds, typ); k != exportedtypes.Never && !seen[typ] {
					seen[typ] = true
					hints = append(hints, "hint: "+exportedtypes.Fix(typ, k))
				}
			}
		}
	}
	sort.Strings(hints)
	return strings.Join(hints, "\n")
}
