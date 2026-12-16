// Copyright 2026 The Aflock Authors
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

// Package notcarried names the plugin attestor modules presets/all deliberately
// does not blank-import. It is the one list both presets/all's import-drift test
// and the catalogtest contract harness read, so the preset's carried set and the
// fixtures the harness requires to be registered cannot disagree.
package notcarried

// Attestors maps a plugins/attestors module directory to why presets/all does
// not import it. Each entry needs its reason: an unexplained exemption is how a
// forgotten import hides.
var Attestors = map[string]string{
	"agent-session": "in cilock since its first PR (docs/design/planned/agent-work-provenance.md section 5.1, " +
		"judge); like change-approval, the follow-up that adds it to this preset with its catalog entries and " +
		"output contract removes this line.",
	"agent-session-usage": "beside agent-session, which this preset does not carry either; cilock adds it in code " +
		"next to the checkpoint (docs/design/planned/pushgate-compute/tokens-signed.md slice 3), and the " +
		"follow-up that adds agent-session to this preset adds this one and removes this line.",
	"change-approval": "in cilock since its first PR (docs/design/planned/policy-drafting.md section 6, judge); " +
		"like design-signoff, the follow-up that adds it to this preset with its catalog entries and output " +
		"contract removes this line.",
	"compliance-evidence": "in cilock since its first PR; like change-approval, the follow-up that adds it " +
		"to this preset with its catalog entries and output contract removes this line.",
	"design-signoff": "in cilock since its first PR (#16593, design-signoff-attestation.md PR A); " +
		"the follow-up that adds it to this preset with its catalog entries and output contract " +
		"removes this line.",
	"network-flows": "in cilock since its first PR (docs/design/planned/network-flows-attestor.md); the follow-up that adds it to this preset with its catalog entries and output contract removes this line.",
	"platform": "a library, not a self-registering plugin: it has no init(). The cilock " +
		"adapter (cilock/internal/attestors/platform) supplies the session binding and " +
		"registers the name, and cilock/internal cannot be imported from here, so " +
		"importing the package into this preset would register nothing. A cilock-all " +
		"binary therefore has no platform attestor, and dropDefaultPlatformAttestor in " +
		"cilock/internal/options/run.go trims it from the auto defaults.",
}
