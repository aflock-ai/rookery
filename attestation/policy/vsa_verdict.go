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
	"strconv"
	"strings"
	"unicode/utf8"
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
		return ErrExternalVerdictNotPassed{External: name, Result: got}
	}
	return nil
}

// ErrExternalVerdictNotPassed is checkVerdict's refusal. A customer reads it
// after upgrading, so it names the change, the external by its policy name,
// the signed value that caused it, and both fixes, with the opt-in's
// condition stated before the opt-in. The required-external error clips a
// refused candidate's reason at maxExternalDiagnosticReason, so the displayed
// values are bounded (the result is signer-supplied) and the whole message
// always fits: a clip can never leave the opt-in without its condition.
type ErrExternalVerdictNotPassed struct {
	// External is the external attestation's name in the policy.
	External string
	// Result is the signed verificationResult, or "<absent>".
	Result string
}

// The quoted values shown in the refusal are bounded in bytes after quoting,
// since quoting can expand a control byte fourfold.
const (
	maxVerdictDisplayExternal = 72
	maxVerdictDisplayResult   = 40
)

func (e ErrExternalVerdictNotPassed) Error() string {
	name := quoteClipped(e.External, maxVerdictDisplayExternal)
	return fmt.Sprintf("external attestation %[1]s: signed verificationResult is %[2]s, not %[3]s. "+
		"Since cilock v4.11.0 an external refuses a non-%[3]s verification summary even when an allowed functionary signed it "+
		"(earlier versions admitted it unless Rego denied it). "+
		"Fix: make the run that produced it pass. Only if this external's regopolicies deny every result you do not accept, "+
		`set "admitFailedVerdicts": true on externalAttestations %[1]s`,
		name, quoteClipped(e.Result, maxVerdictDisplayResult), passedVerdict)
}

// quoteClipped quotes s as %q does and, when the quoted form is longer than
// n bytes, cuts it on a rune boundary and closes it with `…"`.
func quoteClipped(s string, n int) string {
	q := strconv.Quote(s)
	if len(q) <= n {
		return q
	}
	cut := n - len(`…"`)
	for cut > 0 && !utf8.RuneStart(q[cut]) {
		cut--
	}
	return q[:cut] + `…"`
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
