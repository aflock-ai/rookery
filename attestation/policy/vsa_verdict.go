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
	"fmt"
	"strings"
)

// verdictPredicatePrefixes name the verification-summary predicate families:
// SLSA VSA (https://slsa.dev/verification_summary/v1) and Pushgate's push
// verdict ladder (https://pushgate.dev/verification_summary/v0.x). Both carry
// a top-level verificationResult whose only passing value is PASSED.
var verdictPredicatePrefixes = []string{
	"https://slsa.dev/verification_summary/",
	"https://pushgate.dev/verification_summary/",
}

// passedVerdict is the one verificationResult that admits by default.
const passedVerdict = "PASSED"

// checkVerdict refuses a signed verification summary whose verificationResult
// is not exactly PASSED, unless the external opted in with
// admitFailedVerdicts. cilock verify signs a VSA on failure as well as on
// success, so a valid signature by an allowed functionary does not make the
// child's verdict a pass; without this, an external with no Rego admitted a
// FAILED child. The verdict is read from the signed payload, the bytes the
// functionary signed; a verification summary whose payload does not decode is
// refused. Other predicate types pass through untouched.
func checkVerdict(name string, admitFailed bool, predicateType string, payload []byte) error {
	signedType, _, _ := signedString(payload, "predicateType")
	// Either reading of the type marks a verdict: the decoded statement's and
	// the signed payload's, so a source that left one empty cannot skip it.
	if admitFailed || (!isVerdictPredicate(predicateType) && !isVerdictPredicate(signedType)) {
		return nil
	}
	got, ok, err := signedString(payload, "predicate", "verificationResult")
	if err != nil {
		return fmt.Errorf("external attestation %q: the signed verification summary does not decode, so its verdict cannot be read: %w", name, err)
	}
	if !ok {
		got = "<absent>"
	}
	if got != passedVerdict {
		return fmt.Errorf("external attestation %q: signed verificationResult is %q, not %s; a FAILED verification summary is still signed, so it never satisfies an external unless the external sets admitFailedVerdicts", name, got, passedVerdict)
	}
	return nil
}

// signedString reads the string at an exact key path in a signed JSON
// payload. encoding/json matches struct field names case-insensitively, so a
// struct decode of {"verificationResult":"FAILED","VerificationResult":"PASSED"}
// yields PASSED; a map keeps both keys apart and the lookup is exact. ok is
// false when a key is absent; a value that is not an object on the way, or not
// a string at the end, is an error (null reads as "").
func signedString(payload []byte, path ...string) (s string, ok bool, err error) {
	cur := json.RawMessage(payload)
	for _, key := range path {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(cur, &obj); err != nil {
			return "", false, err
		}
		v, found := obj[key]
		if !found {
			return "", false, nil
		}
		cur = v
	}
	if err := json.Unmarshal(cur, &s); err != nil {
		return "", false, err
	}
	return s, true, nil
}

func isVerdictPredicate(predicateType string) bool {
	for _, p := range verdictPredicatePrefixes {
		if strings.HasPrefix(predicateType, p) {
			return true
		}
	}
	return false
}
