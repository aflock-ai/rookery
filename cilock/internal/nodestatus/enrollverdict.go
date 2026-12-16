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

package nodestatus

import "strconv"

// EnrollVerdict is the last line of the human form on a host where a node
// enrolls but has no launch boundary: Windows, where cilock node status reads
// the TPM through TBS, its EK, the node key and the registration, and nothing
// a launcher installs (alps2-contract.md A17,
// docs/design/planned/windows-tpm-node-key.md). It never says "Ready to
// launch": nothing on such a host launches, and the platform was not asked.
func EnrollVerdict(facts []Fact) string {
	n, unk := 0, 0
	for _, f := range facts {
		switch {
		case f.ID == IDTPM && f.State == StateAbsent:
			return "No TPM 2.0 is reachable through TBS, so this host cannot hold a TPM node key and cilock node enroll cannot register it."
		case problem[f.State]:
			n++
		case f.State == StateUnknown:
			unk++
		}
	}
	switch {
	case n == 1:
		return "Not enrolled: 1 part is not in place."
	case n > 1:
		return "Not enrolled: " + strconv.Itoa(n) + " parts are not in place."
	case unk > 0:
		return "Not known: " + strconv.Itoa(unk) + " part(s) could not be read. Run from an elevated prompt to see them."
	}
	return "Enrolled: the TPM holds the node key enroll registered. Status has not asked the platform whether the registration is still valid, " +
		"and this host has no launch boundary yet, so no ALPS 2 level is credited to it."
}
