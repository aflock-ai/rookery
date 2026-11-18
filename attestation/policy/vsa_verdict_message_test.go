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

// jade:ring local

package policy

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

// TestCheckVerdict_RefusalMessage pins checkVerdict's refusal text: the
// external by its policy name, the signed value, the v4.11.0 change, and the
// admitFailedVerdicts fix. The error is typed so a caller (Judge, policy
// prove) can read the external and value without parsing the text.
func TestCheckVerdict_RefusalMessage(t *testing.T) {
	const vsaType = "https://slsa.dev/verification_summary/v1"
	for _, tc := range []struct {
		name, payload, result string
	}{
		{"failed", `{"predicateType":"` + vsaType + `","predicate":{"verificationResult":"FAILED"}}`, `FAILED`},
		{"absent", `{"predicateType":"` + vsaType + `","predicate":{}}`, `<absent>`},
		{"case-variant duplicate", `{"predicateType":"` + vsaType + `","predicate":{"verificationResult":"FAILED","VerificationResult":"PASSED"}}`, `FAILED`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkVerdict("release-gate", false, vsaType, []byte(tc.payload))
			var refusal ErrExternalVerdictNotPassed
			require.True(t, errors.As(err, &refusal), "%v", err)
			require.Equal(t, ErrExternalVerdictNotPassed{External: "release-gate", Result: tc.result}, refusal)
			require.Equal(t, `external attestation "release-gate": signed verificationResult is "`+tc.result+`", not PASSED. `+
				`Since cilock v4.11.0 an external refuses a non-PASSED verification summary even when an allowed functionary signed it `+
				`(earlier versions admitted it unless Rego denied it). `+
				`Fix: make the run that produced it pass. Only if this external's regopolicies deny every result you do not accept, `+
				`set "admitFailedVerdicts": true on externalAttestations "release-gate"`, err.Error())
		})
	}
	require.NoError(t, checkVerdict("release-gate", true, vsaType, []byte(`{"predicate":{"verificationResult":"FAILED"}}`)))
}

// TestCheckVerdict_RefusalSurvivesTheDiagnosticClip: the required-external
// error clips each refused candidate's reason at maxExternalDiagnosticReason.
// The result is signer-supplied and the name is the policy's, so for any
// size of either the refusal must fit whole, and the opt-in's condition must
// come before the opt-in, or a clip could show "admitFailedVerdicts": true
// without the condition that makes it safe.
func TestCheckVerdict_RefusalSurvivesTheDiagnosticClip(t *testing.T) {
	for name, e := range map[string]ErrExternalVerdictNotPassed{
		"long result":            {External: "release-gate", Result: strings.Repeat("F", 250)},
		"long name":              {External: strings.Repeat("n", 250), Result: "FAILED"},
		"control bytes in both":  {External: strings.Repeat("\x01", 250), Result: strings.Repeat("\x02", 250)},
		"multibyte at the clips": {External: strings.Repeat("é", 125), Result: strings.Repeat("日", 90)},
	} {
		t.Run(name, func(t *testing.T) {
			msg := e.Error()
			require.Equal(t, msg, clipDiagnostic(msg, maxExternalDiagnosticReason), "the diagnostic clip would cut the refusal")
			condition := strings.Index(msg, "Only if this external's regopolicies deny every result you do not accept")
			optIn := strings.Index(msg, `"admitFailedVerdicts": true`)
			require.True(t, condition >= 0 && optIn > condition, "the condition must precede the opt-in: %s", msg)
			require.True(t, utf8.ValidString(msg), "a clip split a rune: %q", msg)
		})
	}
}
