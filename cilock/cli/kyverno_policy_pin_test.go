// jade:ring local

//go:build sigstore_verify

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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// cel-go is not a cilock dependency, so these tests do not run Kyverno's CEL.
// They evaluate the rendered verdict expression with evalVerdict, a minimal
// evaluator for the one shape the renderer emits, and model which payload
// Kyverno hands extractPayload with kyvernoAdmits. Neither is Kyverno; an
// in-cluster run is the kyverno-dogfood.yml keyless action.

const (
	kpPolicyDigest    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	kpOtherPolicy     = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	kpVerdictPrefix   = podImages + ".all(image, extractPayload(image, attestations.vsa).predicate.attestations.exists(a, "
	kpVerifyPlatform  = podImages + ".all(image, verifyAttestationSignatures(image, attestations.vsa, [attestors.platform]) > 0)"
	kpVerdictValidate = 1
)

// evalVerdict evaluates the rendered verdict validation against one image's
// extracted statement. It reads only a conjunction of a.<path> == '<literal>'
// terms inside the exists(); any other shape fails the test, so it never
// passes an expression it did not read. A missing field is false here where
// CEL would raise an error; Kyverno denies on both.
func evalVerdict(t *testing.T, expr string, statement map[string]any) bool {
	t.Helper()
	body, ok := strings.CutPrefix(expr, kpVerdictPrefix)
	require.True(t, ok, "verdict validation has an unexpected shape: %s", expr)
	body, ok = strings.CutSuffix(body, "))")
	require.True(t, ok, "verdict validation has an unexpected shape: %s", expr)
	atts, _ := kpLookup(statement, "predicate.attestations").([]any)
	for _, el := range atts {
		if kpAllTerms(t, body, el) {
			return true
		}
	}
	return false
}

func kpAllTerms(t *testing.T, body string, el any) bool {
	t.Helper()
	for _, term := range strings.Split(body, " && ") {
		lhs, rhs, ok := strings.Cut(term, " == ")
		require.True(t, ok && strings.HasPrefix(lhs, "a.") && len(rhs) >= 2 && rhs[0] == '\'' && rhs[len(rhs)-1] == '\'' &&
			!strings.Contains(rhs[1:len(rhs)-1], "'"), "term outside the evaluator's subset: %s", term)
		if got, _ := kpLookup(el, strings.TrimPrefix(lhs, "a.")).(string); got != rhs[1:len(rhs)-1] {
			return false
		}
	}
	return true
}

func kpLookup(v any, path string) any {
	for _, k := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

// kpVSA is one attestation in a collection: a SLSA VSA with a verdict about a
// policy (slsa.VerificationSummary).
func kpVSA(result, policySHA256 string) map[string]any {
	return map[string]any{"type": vsaPredicateType, "attestation": map[string]any{
		"verificationResult": result,
		"policy":             map[string]any{"uri": "https://aflock.ai/policy/v0.1", "digest": map[string]any{"sha256": policySHA256}},
	}}
}

func kpCollection(vsas ...map[string]any) map[string]any {
	atts := make([]any, 0, len(vsas))
	for _, v := range vsas {
		atts = append(atts, v)
	}
	return map[string]any{"predicateType": collectionPredicateType, "predicate": map[string]any{"attestations": atts}}
}

// kpReferrer is one Sigstore bundle attached to the image.
type kpReferrer struct {
	platformSigned bool
	statement      map[string]any
}

// kyvernoAdmits models Kyverno v1.19.1 for the signature and verdict
// validations. verifyAttestationSignatures counts the attestors with at least
// one verified bundle. extractPayload returns one statement per predicate
// type, from verified bundles only: cosign v3.1.2 drops every bundle that
// fails VerifyNewBundle (pkg/cosign/verify.go:1926-1979), Kyverno stores each
// survivor under its predicate type, the last one winning
// (pkg/image/verifiers/ivpol/cosign/verifier.go:170-189), and extractPayload
// reads only that store (kyverno/sdk imagedataloader loader.go:291-306).
func kyvernoAdmits(t *testing.T, p renderedPolicy, refs []kpReferrer) bool {
	t.Helper()
	var payload map[string]any
	for _, r := range refs {
		if r.platformSigned {
			payload = r.statement
		}
	}
	require.Equal(t, kpVerifyPlatform, p.Spec.Validations[0]["expression"])
	if payload == nil {
		return false
	}
	return evalVerdict(t, p.Spec.Validations[kpVerdictValidate]["expression"], payload)
}

// The verdict must be PASSED for the pinned policy, on one and the same VSA.
// A PASSED VSA about any other policy, or a PASSED VSA next to a FAILED one for
// the pinned policy, admits nothing.
func TestKyvernoKeylessPolicyPinsThePolicyDigest(t *testing.T) {
	pki := newPlatformPKI(t)
	srv := platformServer(t, goodSigning(pki), kpPEM(pki.tsaLeaf.cert, pki.tsaRoot.cert))
	p, _ := renderKeyless(t, "--platform-url", srv.URL, "--image", "r/*", "--policy-digest", kpPolicyDigest)

	for name, tc := range map[string]struct {
		statement map[string]any
		admit     bool
	}{
		"PASSED for the pinned policy":     {kpCollection(kpVSA("PASSED", kpPolicyDigest)), true},
		"PASSED for another policy":        {kpCollection(kpVSA("PASSED", kpOtherPolicy)), false},
		"FAILED for the pinned policy":     {kpCollection(kpVSA("FAILED", kpPolicyDigest)), false},
		"PASSED with no policy digest":     {kpCollection(kpVSA("PASSED", "")), false},
		"PASSED other, FAILED pinned":      {kpCollection(kpVSA("PASSED", kpOtherPolicy), kpVSA("FAILED", kpPolicyDigest)), false},
		"pinned digest in upper case only": {kpCollection(kpVSA("PASSED", strings.ToUpper(kpPolicyDigest))), false},
	} {
		t.Run(name, func(t *testing.T) {
			got := kyvernoAdmits(t, p, []kpReferrer{{platformSigned: true, statement: tc.statement}})
			require.Equal(t, tc.admit, got)
		})
	}
}

// A platform-signed FAILED verdict next to an untrusted PASSED one is refused
// in either referrer order, with and without a pin: extractPayload reads only
// what verifyAttestationSignatures verified against [attestors.platform].
func TestKyvernoKeylessPolicyRefusesUntrustedPassedNextToPlatformFailed(t *testing.T) {
	pki := newPlatformPKI(t)
	srv := platformServer(t, goodSigning(pki), kpPEM(pki.tsaLeaf.cert, pki.tsaRoot.cert))
	pinned, _ := renderKeyless(t, "--platform-url", srv.URL, "--image", "r/*", "--policy-digest", kpPolicyDigest)
	unpinned, _ := renderKeyless(t, "--platform-url", srv.URL, "--image", "r/*", "--action", "Audit")

	// The verdict is read from the attestation the signature check verified,
	// with the platform as its only attestor: nothing else feeds it.
	for _, p := range []renderedPolicy{pinned, unpinned} {
		require.Len(t, p.Spec.Attestors, 1)
		require.Len(t, p.Spec.Attestations, 1)
		require.Equal(t, "vsa", p.Spec.Attestations[0].Name)
		for _, v := range p.Spec.Validations[1:] {
			require.Contains(t, v["expression"], "extractPayload(image, attestations.vsa)")
			require.NotContains(t, v["expression"], "image_data", "a verdict read outside the verified attestations")
		}
	}

	failed := kpReferrer{platformSigned: true, statement: kpCollection(kpVSA("FAILED", kpPolicyDigest))}
	forged := kpReferrer{platformSigned: false, statement: kpCollection(kpVSA("PASSED", kpPolicyDigest))}
	for name, p := range map[string]renderedPolicy{"pinned": pinned, "unpinned": unpinned} {
		for order, refs := range map[string][]kpReferrer{
			"untrusted last":  {failed, forged},
			"untrusted first": {forged, failed},
			"untrusted alone": {forged},
		} {
			t.Run(name+"/"+order, func(t *testing.T) {
				require.False(t, kyvernoAdmits(t, p, refs))
			})
		}
	}
}

// Deny without a pin would admit a PASSED verdict about any policy the
// platform evaluated; Audit only reports, so it may render unpinned.
func TestKyvernoKeylessPolicyPinFlag(t *testing.T) {
	pki := newPlatformPKI(t)
	tsaChain := kpPEM(pki.tsaLeaf.cert, pki.tsaRoot.cert)
	srv := platformServer(t, goodSigning(pki), tsaChain)
	run := func(extra ...string) error {
		return executeCmd(append([]string{"kyverno", "policy", "--keyless", "--platform-url", srv.URL, "--image", "r/*"}, extra...)...)
	}

	require.ErrorContains(t, run(), "--policy-digest")
	for _, bad := range []string{"sha256:" + kpPolicyDigest, strings.ToUpper(kpPolicyDigest), kpPolicyDigest[:63], kpPolicyDigest + "0", "gitoid:blob:sha256:" + kpPolicyDigest} {
		require.ErrorContains(t, run("--policy-digest", bad), "--policy-digest", bad)
	}

	p, _ := renderKeyless(t, "--platform-url", srv.URL, "--image", "r/*", "--action", "Audit")
	require.NotContains(t, p.Spec.Validations[kpVerdictValidate]["expression"], "policy.digest")
	p, _ = renderKeyless(t, "--platform-url", srv.URL, "--image", "r/*", "--policy-digest", kpPolicyDigest)
	require.Contains(t, p.Spec.Validations[kpVerdictValidate]["expression"], "a.attestation.policy.digest.sha256 == '"+kpPolicyDigest+"'")
	require.Contains(t, p.Spec.Validations[kpVerdictValidate]["message"], kpPolicyDigest)
}
