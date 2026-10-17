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
	"crypto"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/slsa"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle"
)

// kyvernoReferrerLimit is Kyverno 1.19.1's attestationlimit: with type
// SigstoreBundle it fails an image with more than 50 referrers of ANY artifact
// type, counted before its bundle filter (pkg/image/verifiers/cpol/cosign/
// sigstore.go:29,104-108 at v1.19.1).
const kyvernoReferrerLimit = 50

// kyvernoBundlePrefix is the artifactType prefix Kyverno reads (sigstore.go:108).
const kyvernoBundlePrefix = "application/vnd.dev.sigstore.bundle"

// referrer is one entry of the image's referrers list.
type referrer struct {
	Digest       string
	ArtifactType string
}

// fetchedBundle is one bundle referrer's bytes, or why they could not be read.
type fetchedBundle struct {
	Digest string
	Bytes  []byte
	Err    error
}

// vsaFinding is what explain learned about one bundle.
type vsaFinding struct {
	Referrer     string    `json:"referrer"`
	Verified     bool      `json:"verified"`
	KeyID        string    `json:"keyid,omitempty"`
	Result       string    `json:"verificationResult,omitempty"`
	TimeVerified time.Time `json:"timeVerified,omitempty"`
	PolicyDigest string    `json:"policyDigest,omitempty"`
	Problem      string    `json:"problem,omitempty"`
}

// kyvernoExplanation is the verdict explain prints.
type kyvernoExplanation struct {
	Image     string       `json:"image"`
	Route     string       `json:"route"`
	Referrers int          `json:"referrers"`
	Bundles   []vsaFinding `json:"bundles"`
	Admit     bool         `json:"admit"`
	// Incomplete is set when a bundle could not be read: the answer is then
	// "could not tell", never a verdict.
	Incomplete bool   `json:"incomplete,omitempty"`
	Reason     string `json:"reason"`
}

// explainKyverno decides what a Kyverno 1.19.1 ClusterPolicy written by the
// integrations catalog (verifyImages type SigstoreBundle, a static key, PASSED
// plus timeVerified within maxAge) would do with an image, and says why in
// words. It mirrors Kyverno: a bundle that does not verify under the trusted
// keys is skipped, not denied (sigstore.go:79-85), and every bundle that does
// verify must pass (pkg/engine/internal/imageverifier.go:572-581).
//
// policyDigest, when set, mirrors the policy's optional pin on the VSA's
// policy.digest.sha256; maxAge 0 mirrors a policy with no freshness condition
// (platform Enforce's VSA rule).
func explainKyverno(imageDigest string, refs []referrer, bundles []fetchedBundle, verifiers []cryptoutil.Verifier, policyDigest string, maxAge time.Duration, now time.Time) kyvernoExplanation {
	out := kyvernoExplanation{Image: imageDigest, Route: routeReferrers, Referrers: len(refs)}
	for _, b := range bundles {
		out.Bundles = append(out.Bundles, inspectBundle(imageDigest, b, verifiers))
	}
	if reason, incomplete, stop := precheck(len(refs), out.Bundles); stop {
		out.Reason, out.Incomplete = reason, incomplete
		return out
	}
	verified, reason := trustedVSAs(out.Bundles)
	if verified == nil {
		out.Reason = reason
		return out
	}
	if reason := firstFailingVSA(verified, policyDigest, maxAge, now); reason != "" {
		out.Reason = reason
		return out
	}
	out.Admit = true
	window := "with no freshness window"
	if maxAge > 0 {
		window = "verified within " + maxAge.String()
	}
	out.Reason = fmt.Sprintf("would admit: %d trusted VSA(s), all PASSED, %s", len(verified), window)
	return out
}

// precheck answers what Kyverno decides before it reads any VSA: over the
// referrer limit, a bundle that could not be read (then nothing is known), or
// no bundle at all.
func precheck(referrers int, findings []vsaFinding) (reason string, incomplete, stop bool) {
	if referrers > kyvernoReferrerLimit {
		return fmt.Sprintf("the image has %d referrers and Kyverno refuses more than %d of any kind; delete superseded VSAs, signatures or SBOMs, or re-attach with `cilock attach --replace`", referrers, kyvernoReferrerLimit), false, true
	}
	for _, f := range findings {
		if strings.HasPrefix(f.Problem, problemUnreadable) {
			return fmt.Sprintf("bundle %s could not be read (%s), so this explanation is incomplete; fix registry access and run again", f.Referrer, f.Problem), true, true
		}
	}
	if len(findings) == 0 {
		return "no VSA is attached: the image has no Sigstore bundle referrer. Kyverno reports this as \"no matching signatures found\"; attach one with `cilock attach`", false, true
	}
	return "", false, false
}

// trustedVSAs returns the VSAs the trusted keys verify, or nil and why none did.
func trustedVSAs(findings []vsaFinding) ([]vsaFinding, string) {
	var verified []vsaFinding
	var unknownKeys []string
	for _, f := range findings {
		switch {
		case f.Verified:
			verified = append(verified, f)
		case f.Problem == problemUnknownKey:
			unknownKeys = append(unknownKeys, f.KeyID)
		}
	}
	if len(verified) > 0 {
		return verified, ""
	}
	if len(unknownKeys) > 0 {
		return nil, fmt.Sprintf("a VSA is attached but none is signed by a trusted key (signed by %s). Kyverno reports this as \"no matching signatures found\", the same message as no VSA at all", strings.Join(unknownKeys, ", "))
	}
	return nil, "bundles are attached but none holds a verifiable VSA for this image (see each bundle's problem)"
}

// firstFailingVSA applies the policy's conditions to every trusted VSA, in
// the order a reader acts on them: result, policy pin, age.
func firstFailingVSA(verified []vsaFinding, policyDigest string, maxAge time.Duration, now time.Time) string {
	for _, f := range verified {
		if f.Problem != "" {
			return fmt.Sprintf("bundle %s is signed by a trusted key but %s, so what it says cannot be read. Kyverno requires every trusted VSA to pass, so replace it with a well-formed verdict (`cilock attach --replace`)", f.Referrer, f.Problem)
		}
	}
	for _, f := range verified {
		if f.Result != string(slsa.PassedVerificationResult) {
			return fmt.Sprintf("an attached VSA says %s (%s). Kyverno requires every trusted VSA to pass, so replace it with a new verdict (`cilock attach --replace`)", f.Result, f.Referrer)
		}
	}
	for _, f := range verified {
		if policyDigest != "" && !strings.EqualFold(f.PolicyDigest, policyDigest) {
			return fmt.Sprintf("an attached VSA was verified against another policy (sha256 %s, want %s) (%s). Kyverno requires every trusted VSA to pass the pin", f.PolicyDigest, policyDigest, f.Referrer)
		}
	}
	for _, f := range verified {
		if age := now.Sub(f.TimeVerified); maxAge > 0 && age >= maxAge {
			return fmt.Sprintf("an attached VSA was verified %s ago, over the %s window (%s). Re-verify the image and replace its VSA", age.Round(time.Minute), maxAge, f.Referrer)
		}
	}
	return ""
}

const (
	routeReferrers    = "referrers"
	problemUnreadable = "unreadable"
	problemUnknownKey = "signed by a key that is not trusted"
)

// inspectBundle decodes one bundle and checks it the way Kyverno does: the
// DSSE signature under the trusted keys, the in-toto statement naming the
// image digest, the VSA predicate type, then the predicate fields.
func inspectBundle(imageDigest string, b fetchedBundle, verifiers []cryptoutil.Verifier) vsaFinding {
	f := vsaFinding{Referrer: b.Digest}
	if b.Err != nil {
		f.Problem = problemUnreadable + ": " + b.Err.Error()
		return f
	}
	env, err := ocibundle.ToEnvelope(b.Bytes)
	if err != nil {
		f.Problem = "not a Sigstore bundle cilock can read: " + err.Error()
		return f
	}
	if len(env.Signatures) == 1 {
		f.KeyID = env.Signatures[0].KeyID
	}
	if _, err := env.Verify(dsse.VerifyWithVerifiers(verifiers...)); err != nil {
		f.Problem = problemUnknownKey
		return f
	}
	// From here the bundle is the trusted key's own claim. One explain cannot
	// decode is kept as Verified with its Problem set, so firstFailingVSA
	// denies on it instead of letting it drop out of the set every member of
	// which must pass (Codex, #13447).
	var stmt intoto.Statement
	if err := json.Unmarshal(env.Payload, &stmt); err != nil {
		f.Verified = true
		f.Problem = "its signed payload is not an in-toto statement"
		return f
	}
	if stmt.PredicateType != slsa.VerificationSummaryPredicate {
		f.Problem = fmt.Sprintf("signed statement is %s, not a VSA", stmt.PredicateType)
		return f
	}
	if !statementNamesDigest(stmt, imageDigest) {
		f.Problem = "the VSA is signed but its subjects do not name this image digest"
		return f
	}
	var vsa slsa.VerificationSummary
	f.Verified = true
	if err := json.Unmarshal(stmt.Predicate, &vsa); err != nil {
		f.Problem = "its VSA predicate does not parse: " + err.Error()
		return f
	}
	f.Result = string(vsa.VerificationResult)
	f.TimeVerified = vsa.TimeVerified
	for alg, v := range vsa.Policy.Digest {
		if alg.Hash == crypto.SHA256 && !alg.GitOID && !alg.DirHash {
			f.PolicyDigest = v
		}
	}
	return f
}

// statementNamesDigest reports whether any subject carries the image digest
// ("sha256:<hex>") under its algorithm. Binding is by digest, never by name.
func statementNamesDigest(stmt intoto.Statement, imageDigest string) bool {
	alg, hex, ok := strings.Cut(imageDigest, ":")
	if !ok {
		return false
	}
	for _, s := range stmt.Subject {
		if v, ok := s.Digest[alg]; ok && strings.EqualFold(v, hex) {
			return true
		}
	}
	return false
}
