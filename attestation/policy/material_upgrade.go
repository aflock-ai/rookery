// Copyright 2026 The Rookery Contributors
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
	"fmt"
	"sort"

	"github.com/aflock-ai/rookery/attestation"
)

// refuseConflictedUpgrade enforces rule 2 of design
// docs/design/planned/trace-material-read-conflicts.md section 9 (#13477): a
// material/v0.4 body that signed read conflicts never answers a requirement,
// or a cross-step context key, naming a material/v0.3 spelling. The v0.4
// leaves omit a disputed path, so Rego written for v0.3 would read the body as
// if the path had never been read, and a deny rule keyed on it would silently
// pass. A v0.4 body with no conflicts answers a v0.3 pin as a v0.3 body would.
// Under a v0.4 pin the artifactsFrom rules (material_conflicts.go) decide.
//
// A v0.4 body whose conflicts this verifier cannot read (it decoded to no
// MaterialConflicter) is refused under a v0.3 pin rather than assumed clean.
func refuseConflictedUpgrade(wantType string, att attestation.CollectionAttestation) error {
	if attestation.ResolveLegacyType(att.Type) != attestation.MaterialTypeV04 ||
		attestation.ResolveLegacyType(wantType) == attestation.MaterialTypeV04 {
		return nil
	}
	mc, ok := att.Attestation.(attestation.MaterialConflicter)
	if !ok {
		return fmt.Errorf("%s evidence cannot answer %s: its signed read conflicts could not be read (#13477)", att.Type, wantType)
	}
	conflicts := mc.MaterialConflicts()
	if len(conflicts) == 0 {
		return nil
	}
	paths := make([]string, 0, len(conflicts))
	for p := range conflicts {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return fmt.Errorf("%s evidence cannot answer %s, which cannot see read conflicts (%d disputed path(s)): %w",
		att.Type, wantType, len(paths), ErrConflictingMaterial{Path: paths[0], Materials: conflicts[paths[0]]})
}

// refuseConflictedContextBody applies refuseConflictedUpgrade to every key the
// cross-step context would show att under (addStepContextBody) that the
// downstream step's Rego can read.
func refuseConflictedContextBody(att attestation.CollectionAttestation, depStep string, need *stepsNeed) error {
	for _, key := range attestation.RenamedSpellings(att.Type) {
		if !need.wantsType(depStep, key) && !need.wantsCollectionAttestation(depStep, key) {
			continue
		}
		if err := refuseConflictedUpgrade(key, att); err != nil {
			return fmt.Errorf("step %q: %w", depStep, err)
		}
	}
	return nil
}
