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
	"crypto/x509"
	"fmt"

	"github.com/aflock-ai/rookery/attestation/assurance"
)

// Signer assurance, modeled in formal/cilock-policy (Trust.lean meetsMin,
// TrustProofs.lean meetsMin_sound) and held to it by TestFormalDifferentialAssurance.
//
// The platform Fulcio stamps the signing token's `acr` on the leaf in a fork-local
// extension; judge reads it in jade/factory/admission/certverify. A policy that means
// "a person, at AAL2" needs the same reading, or an agent's leaf (which has no such
// extension) and a person's are indistinguishable to the functionary.

var minAssuranceRanks = map[string]int{"aal1": 1, "aal2": 2, "aal3": 3}

// leafAssuranceRank is the leaf's level as a rank, or 0 when the extension is
// absent, repeated, not a UTF8String, or an unknown value (leafRank in the model).
// The reading is assurance.Level, the one parser every reader shares (#12619).
func leafAssuranceRank(cert *x509.Certificate) int {
	level, err := assurance.Level(cert.Extensions)
	if err != nil {
		return 0
	}
	return minAssuranceRanks[level]
}

// checkMinAssurance enforces CertConstraint.MinAssuranceLevel (meetsMin in the model).
func checkMinAssurance(min string, cert *x509.Certificate) error {
	if min == "" {
		return nil
	}
	want, ok := minAssuranceRanks[min]
	if !ok {
		return fmt.Errorf("minassurancelevel %q is not aal1, aal2 or aal3; failing closed", min)
	}
	if got := leafAssuranceRank(cert); got < want {
		if got == 0 {
			return fmt.Errorf("signer's leaf states no single known assurance level; %s required", min)
		}
		return fmt.Errorf("signer's leaf is at aal%d; %s required", got, min)
	}
	return nil
}
