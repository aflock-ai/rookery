// jade:ring local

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
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type thresholdKey struct {
	signer   cryptoutil.Signer
	verifier cryptoutil.Verifier
	id       string
}

func newThresholdKey(t *testing.T) thresholdKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	v := cryptoutil.NewECDSAVerifier(&priv.PublicKey, crypto.SHA256)
	id, err := v.KeyID()
	require.NoError(t, err)
	return thresholdKey{signer: cryptoutil.NewECDSASigner(priv, crypto.SHA256), verifier: v, id: id}
}

// renamedVerifier is the same public key presented under another key ID, the
// way a policy can list one key twice (a PEM entry and a KMS reference).
type renamedVerifier struct {
	cryptoutil.Verifier
	id string
}

func (r renamedVerifier) KeyID() (string, error) { return r.id, nil }

// signedCollection signs a collection statement with every signer and runs
// real DSSE verification against the policy's verifiers, keeping only the
// verifiers whose signature checked out, exactly as the verified source does.
func signedCollection(t *testing.T, signers []cryptoutil.Signer, verifiers []cryptoutil.Verifier, tamper func(*dsse.Envelope)) source.CollectionVerificationResult {
	t.Helper()
	stmt := intoto.Statement{
		Type:          "https://in-toto.io/Statement/v0.1",
		PredicateType: attestation.CollectionType,
		Predicate:     json.RawMessage(`{"name":"build","attestations":[]}`),
	}
	body, err := json.Marshal(stmt)
	require.NoError(t, err)
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(body), dsse.SignWithSigners(signers...))
	require.NoError(t, err)
	require.Len(t, env.Signatures, len(signers), "every signer must add its own signature")
	if tamper != nil {
		tamper(&env)
	}
	checked, err := env.Verify(dsse.VerifyWithVerifiers(verifiers...))
	require.NoError(t, err, "at least one signature must verify for the policy layer to see the envelope")
	passed := make([]cryptoutil.Verifier, 0, len(checked))
	for _, c := range checked {
		if c.Error == nil {
			passed = append(passed, c.Verifier)
		}
	}
	return source.CollectionVerificationResult{
		Verifiers: passed,
		CollectionEnvelope: source.CollectionEnvelope{
			Envelope:  env,
			Statement: stmt,
		},
	}
}

func keyFunctionary(k thresholdKey) Functionary {
	return Functionary{Type: "publickey", PublicKeyID: k.id}
}

func TestStepThreshold_Validate(t *testing.T) {
	a, b := newThresholdKey(t), newThresholdKey(t)
	mk := func(threshold int) Policy {
		return Policy{Steps: map[string]Step{"build": {
			Name:          "build",
			Functionaries: []Functionary{keyFunctionary(a), keyFunctionary(b)},
			Threshold:     threshold,
		}}}
	}
	for _, ok := range []int{0, 1, 2} {
		assert.NoError(t, mk(ok).Validate(), "threshold %d", ok)
	}
	err := mk(-1).Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), `step "build"`)
	err = mk(3).Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "only 2 functionaries")
}

func TestStepThreshold_JSONBackCompat(t *testing.T) {
	// An omitted threshold must marshal to the exact bytes it did before the
	// field existed: policies are signed, so a re-marshal must not add a key.
	out, err := json.Marshal(Step{Name: "build"})
	require.NoError(t, err)
	assert.NotContains(t, string(out), "threshold")

	var s Step
	require.NoError(t, json.Unmarshal([]byte(`{"name":"build","functionaries":[],"attestations":[],"threshold":2}`), &s))
	assert.Equal(t, 2, s.Threshold)
	out, err = json.Marshal(s)
	require.NoError(t, err)
	assert.Contains(t, string(out), `"threshold":2`)
}

func TestStepThreshold_PolicySignRoundTrip(t *testing.T) {
	a, b := newThresholdKey(t), newThresholdKey(t)
	p := Policy{Steps: map[string]Step{"build": {
		Name:          "build",
		Functionaries: []Functionary{keyFunctionary(a), keyFunctionary(b)},
		Threshold:     2,
	}}}
	body, err := json.Marshal(p)
	require.NoError(t, err)
	env, err := dsse.Sign("https://witness.testifysec.com/policy/v0.1", bytes.NewReader(body), dsse.SignWithSigners(a.signer))
	require.NoError(t, err)
	_, err = env.Verify(dsse.VerifyWithVerifiers(a.verifier))
	require.NoError(t, err)

	for _, payloadType := range []string{PolicyPredicate, PolicyPredicateV02} {
		got, err := DecodePolicyEnvelope(payloadType, env.Payload)
		require.NoError(t, err, "%s must decode threshold (v0.2 decodes strictly)", payloadType)
		assert.Equal(t, 2, got.Steps["build"].Threshold)
		require.NoError(t, got.Validate())
	}
}

func TestStepThreshold_Verify(t *testing.T) {
	a, b, c := newThresholdKey(t), newThresholdKey(t), newThresholdKey(t)
	allVerifiers := []cryptoutil.Verifier{a.verifier, b.verifier, c.verifier}
	twoOfTwo := Step{Name: "build", Functionaries: []Functionary{keyFunctionary(a), keyFunctionary(b)}, Threshold: 2}

	check := func(step Step, stmt source.CollectionVerificationResult) StepResult {
		return step.checkFunctionaries(context.Background(), nil, []source.CollectionVerificationResult{stmt}, nil)
	}
	requireMissing := func(t *testing.T, res StepResult, missing string) {
		t.Helper()
		assert.Empty(t, res.Passed)
		require.Len(t, res.Rejected, 1)
		var thr ErrFunctionaryThresholdNotMet
		require.True(t, errors.As(res.Rejected[0].Reason, &thr), "reason must be ErrFunctionaryThresholdNotMet, got %v", res.Rejected[0].Reason)
		assert.Contains(t, res.Rejected[0].Reason.Error(), missing, "the error must name the signer that is missing")
	}

	t.Run("both functionaries signed", func(t *testing.T) {
		res := check(twoOfTwo, signedCollection(t, []cryptoutil.Signer{a.signer, b.signer}, allVerifiers, nil))
		assert.Len(t, res.Passed, 1)
		assert.Empty(t, res.Rejected)
	})

	t.Run("only one signed", func(t *testing.T) {
		res := check(twoOfTwo, signedCollection(t, []cryptoutil.Signer{a.signer}, allVerifiers, nil))
		requireMissing(t, res, b.id)
	})

	t.Run("same key signed twice", func(t *testing.T) {
		res := check(twoOfTwo, signedCollection(t, []cryptoutil.Signer{a.signer, a.signer}, allVerifiers, nil))
		requireMissing(t, res, b.id)
	})

	t.Run("wrong second key", func(t *testing.T) {
		res := check(twoOfTwo, signedCollection(t, []cryptoutil.Signer{a.signer, c.signer}, allVerifiers, nil))
		requireMissing(t, res, b.id)
	})

	t.Run("tampered second signature", func(t *testing.T) {
		stmt := signedCollection(t, []cryptoutil.Signer{a.signer, b.signer}, allVerifiers, func(env *dsse.Envelope) {
			env.Signatures[1].Signature[len(env.Signatures[1].Signature)-1] ^= 0xff
		})
		requireMissing(t, check(twoOfTwo, stmt), b.id)
	})

	t.Run("one key listed under two key IDs fills one slot", func(t *testing.T) {
		alias := renamedVerifier{Verifier: a.verifier, id: "awskms:///alias/same-key"}
		step := Step{Name: "build", Threshold: 2, Functionaries: []Functionary{
			keyFunctionary(a),
			{Type: "publickey", PublicKeyID: alias.id},
		}}
		stmt := signedCollection(t, []cryptoutil.Signer{a.signer}, []cryptoutil.Verifier{a.verifier, alias}, nil)
		require.Len(t, stmt.Verifiers, 2, "both key IDs verify the one signature")
		requireMissing(t, check(step, stmt), alias.id)
	})

	t.Run("a certificate over a raw key is the same signer as that key", func(t *testing.T) {
		ca, caKey, _ := generateSelfSignedCert(t, "ca", nil)
		leaf, leafKey := generateLeafCert(t, ca, caKey, "builder", nil, nil, nil)
		certVerifier, err := cryptoutil.NewX509Verifier(leaf, nil, []*x509.Certificate{ca}, time.Now())
		require.NoError(t, err)
		raw := cryptoutil.NewECDSAVerifier(&leafKey.PublicKey, crypto.SHA256)
		rawID, err := raw.KeyID()
		require.NoError(t, err)
		step := Step{Name: "build", Threshold: 2, Functionaries: []Functionary{
			{Type: "root", CertConstraint: CertConstraint{CommonName: "builder", Roots: []string{"ca"}, DNSNames: []string{}, Emails: []string{}, Organizations: []string{}, URIs: []string{}}},
			{Type: "publickey", PublicKeyID: rawID},
		}}
		stmt := source.CollectionVerificationResult{
			Verifiers:          []cryptoutil.Verifier{certVerifier, raw},
			CollectionEnvelope: source.CollectionEnvelope{Statement: intoto.Statement{PredicateType: attestation.CollectionType}},
		}
		res := step.checkFunctionaries(context.Background(), nil, []source.CollectionVerificationResult{stmt}, map[string]TrustBundle{"ca": {Root: ca}})
		assert.Empty(t, res.Passed, "one key behind a cert and a raw key ID must not count twice")
		require.Len(t, res.Rejected, 1)
		var thr ErrFunctionaryThresholdNotMet
		require.ErrorAs(t, res.Rejected[0].Reason, &thr)
		assert.Equal(t, 1, thr.Matched)
	})

	t.Run("two of three", func(t *testing.T) {
		step := Step{Name: "build", Threshold: 2, Functionaries: []Functionary{keyFunctionary(a), keyFunctionary(b), keyFunctionary(c)}}
		res := check(step, signedCollection(t, []cryptoutil.Signer{a.signer, c.signer}, allVerifiers, nil))
		assert.Len(t, res.Passed, 1)
	})

	t.Run("default threshold keeps any-one semantics", func(t *testing.T) {
		step := twoOfTwo
		step.Threshold = 0
		res := check(step, signedCollection(t, []cryptoutil.Signer{a.signer}, allVerifiers, nil))
		assert.Len(t, res.Passed, 1)
		step.Threshold = 1
		res = check(step, signedCollection(t, []cryptoutil.Signer{a.signer}, allVerifiers, nil))
		assert.Len(t, res.Passed, 1)
	})

	t.Run("each counted signature needs its own timestamp when the step has a timestampConstraint", func(t *testing.T) {
		step := twoOfTwo
		step.TimestampConstraint = &TimestampConstraint{MaxAge: "720h"}
		stmt := signedCollection(t, []cryptoutil.Signer{a.signer, b.signer}, allVerifiers, nil)
		// Only a's signature carries a verified TSA time. The step-level
		// constraint alone would pass on a's time; the threshold must not.
		stmt.VerifiedTimestampsByKeyID = map[string][]time.Time{a.id: {time.Now().Add(-time.Hour)}}
		requireMissing(t, check(step, stmt), b.id)

		stmt.VerifiedTimestampsByKeyID[b.id] = []time.Time{time.Now().Add(-time.Hour)}
		res := check(step, stmt)
		assert.Len(t, res.Passed, 1, "%v", res.Rejected)
	})
}

// TestStepThreshold_DistinctSigners: a threshold counts signers, not keys. A
// keyless (Fulcio) signature gets a fresh key on every run, so one identity
// can present any number of distinct keys; counting keys let one person meet
// a two-person rule alone.
func TestStepThreshold_DistinctSigners(t *testing.T) {
	ca, caKey, _ := generateSelfSignedCert(t, "ca", nil)
	bundles := map[string]TrustBundle{"ca": {Root: ca}}
	signerOrg := func(cn string, orgs []string, emails ...string) cryptoutil.Verifier {
		leaf, _ := generateLeafCert(t, ca, caKey, cn, orgs, emails, nil)
		v, err := cryptoutil.NewX509Verifier(leaf, nil, []*x509.Certificate{ca}, time.Now())
		require.NoError(t, err)
		return v
	}
	signer := func(cn string, emails ...string) cryptoutil.Verifier { return signerOrg(cn, nil, emails...) }
	byEmail := func(emails ...string) Functionary {
		return Functionary{Type: "root", CertConstraint: CertConstraint{
			Roots: []string{"ca"}, Emails: emails, CommonName: "*",
			DNSNames: []string{}, Organizations: []string{AllowAllConstraint}, URIs: []string{},
		}}
	}
	run := func(step Step, vs ...cryptoutil.Verifier) StepResult {
		stmt := source.CollectionVerificationResult{
			Verifiers:          vs,
			CollectionEnvelope: source.CollectionEnvelope{Statement: intoto.Statement{PredicateType: attestation.CollectionType}},
		}
		return step.checkFunctionaries(context.Background(), nil, []source.CollectionVerificationResult{stmt}, bundles)
	}
	requireMatched := func(t *testing.T, res StepResult, n int) {
		t.Helper()
		assert.Empty(t, res.Passed)
		require.Len(t, res.Rejected, 1)
		var thr ErrFunctionaryThresholdNotMet
		require.ErrorAs(t, res.Rejected[0].Reason, &thr)
		assert.Equal(t, n, thr.Matched)
	}
	corpTwice := Step{Name: "release", Threshold: 2, Functionaries: []Functionary{byEmail("*@corp.com"), byEmail("*@corp.com")}}

	t.Run("one identity on two keyless certs fills one slot", func(t *testing.T) {
		requireMatched(t, run(corpTwice, signer("", "alice@corp.com"), signer("", "alice@corp.com")), 1)
	})
	t.Run("a case variant of the same email is the same signer", func(t *testing.T) {
		requireMatched(t, run(corpTwice, signer("", "alice@corp.com"), signer("", "ALICE@corp.com")), 1)
	})
	t.Run("a pinned and a wildcard functionary cannot both be filled by the pinned person", func(t *testing.T) {
		step := Step{Name: "release", Threshold: 2, Functionaries: []Functionary{byEmail("alice@corp.com"), byEmail("*@corp.com")}}
		requireMatched(t, run(step, signer("", "alice@corp.com"), signer("", "alice@corp.com")), 1)
	})
	t.Run("two people fill two slots", func(t *testing.T) {
		res := run(corpTwice, signer("", "alice@corp.com"), signer("", "bob@corp.com"))
		assert.Len(t, res.Passed, 1, "%v", res.Rejected)
	})
	t.Run("a shared subject name is one signer", func(t *testing.T) {
		requireMatched(t, run(corpTwice, signer("svc-release", "a@corp.com"), signer("svc-release", "b@corp.com")), 1)
	})
	t.Run("an empty subject is not a shared identity", func(t *testing.T) {
		// Fulcio leaves carry no subject; only the SAN names the signer.
		res := run(corpTwice, signer("", "a@corp.com"), signer("", "b@corp.com"))
		assert.Len(t, res.Passed, 1, "%v", res.Rejected)
	})
	t.Run("an organisation-only subject is not a shared identity", func(t *testing.T) {
		org := []string{"Corp"}
		res := run(corpTwice, signerOrg("", org, "a@corp.com"), signerOrg("", org, "b@corp.com"))
		assert.Len(t, res.Passed, 1, "%v", res.Rejected)
	})
}

// A Fulcio CI certificate (one carrying a Build Signer URI) names a
// workflow; its identity is the workflow, whatever ref it ran at. Two certs
// from one workflow are one signer whether they ran at a branch, a tag, a
// commit SHA (a reusable workflow called by SHA) or a ref that itself holds
// '@', and whatever the workflow file is called.
func TestStepThreshold_OneWorkflowAtAnyRefIsOneSigner(t *testing.T) {
	gh := "https://github.com/org/repo/.github/workflows/release.yml"
	gl := "https://gitlab.com/acme/widget//.gitlab-ci.yml"
	custom := "https://gitlab.com/acme/widget//ci/pipeline"
	sha := "0123456789abcdef0123456789abcdef01234567"
	cases := []struct{ name, wf, a, b string }{
		{"branch and a ref holding '@'", gh, "@refs/heads/main", "@refs/heads/feature@review"},
		{"branch and commit SHA", gh, "@refs/heads/main", "@" + sha},
		{"branch and tag", gh, "@refs/heads/main", "@refs/tags/v1.2.3"},
		{"a GitLab pipeline by branch and SHA", gl, "@refs/heads/main", "@" + sha},
		{"a custom workflow file name by branch and SHA", custom, "@refs/heads/main", "@" + sha},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := uriThreshold(t, c.wf+"@**", true, c.wf+c.a, c.wf+c.b)
			assert.Empty(t, res.Passed)
			require.Len(t, res.Rejected, 1)
			var thr ErrFunctionaryThresholdNotMet
			require.ErrorAs(t, res.Rejected[0].Reason, &thr)
			assert.Equal(t, 1, thr.Matched)
		})
	}
}

// A certificate that is not a Fulcio CI certificate says nothing about a
// ref, so its URIs are identities whole: '@' may be part of the identity.
// Two such identities are two signers, and a 2-of-2 policy pinned to them
// must pass, even when the URIs look like workflows.
func TestStepThreshold_NonCIURIsAreWholeIdentities(t *testing.T) {
	t.Run("identities carrying '@'", func(t *testing.T) {
		res := uriThreshold(t, "https://identity.example/build@*", false,
			"https://identity.example/build@team-a",
			"https://identity.example/build@team-b")
		assert.Len(t, res.Passed, 1, "%v", res.Rejected)
	})
	t.Run("workflow-shaped URIs without a Build Signer URI", func(t *testing.T) {
		wf := "https://github.com/org/repo/.github/workflows/release.yml"
		res := uriThreshold(t, wf+"@**", false, wf+"@refs/heads/main", wf+"@refs/heads/dev")
		assert.Len(t, res.Passed, 1, "%v", res.Rejected)
	})
}

// uriThreshold runs a 2-of-2 step whose functionaries both admit pattern
// against one fresh-key certificate per URI, each with no subject. With ci,
// each certificate also carries the URI as its Fulcio Build Signer URI, as a
// Fulcio CI certificate does.
func uriThreshold(t *testing.T, pattern string, ci bool, uris ...string) StepResult {
	t.Helper()
	ca, caKey, _ := generateSelfSignedCert(t, "ca", nil)
	vs := make([]cryptoutil.Verifier, 0, len(uris))
	for i, uri := range uris {
		u, err := url.Parse(uri)
		require.NoError(t, err)
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(3 + i)), Subject: pkix.Name{}, URIs: []*url.URL{u},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}
		if ci {
			exts, err := certificate.Extensions{Issuer: "https://token.actions.githubusercontent.com", BuildSignerURI: uri}.Render()
			require.NoError(t, err)
			tmpl.ExtraExtensions = exts
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &priv.PublicKey, caKey)
		require.NoError(t, err)
		leaf, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		v, err := cryptoutil.NewX509Verifier(leaf, nil, []*x509.Certificate{ca}, time.Now())
		require.NoError(t, err)
		vs = append(vs, v)
	}
	byURI := Functionary{Type: "root", CertConstraint: CertConstraint{
		Roots: []string{"ca"}, URIs: []string{pattern}, CommonName: "*",
		Emails: []string{}, DNSNames: []string{}, Organizations: []string{AllowAllConstraint},
	}}
	step := Step{Name: "release", Threshold: 2, Functionaries: []Functionary{byURI, byURI}}
	stmt := source.CollectionVerificationResult{
		Verifiers:          vs,
		CollectionEnvelope: source.CollectionEnvelope{Statement: intoto.Statement{PredicateType: attestation.CollectionType}},
	}
	return step.checkFunctionaries(context.Background(), nil, []source.CollectionVerificationResult{stmt}, map[string]TrustBundle{"ca": {Root: ca}})
}
