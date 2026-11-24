// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0
// jade:ring local

package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

// A passing verify names the external attestation that decided it. A caller that records which
// attestation stood for a commit (the lander's Break-Glass trailer names it by gitoid) had no way to
// learn it: the JSON verdict named a passing step's subject but nothing about externals, and
// --vsa-outfile refuses a policy with no step naming the subject.
func TestVerifyJSONNamesPassedExternals(t *testing.T) {
	f := newOfflineVerifyFixture(t)
	artifact := filepath.Join(f.dir, "out.bin")
	require.NoError(t, os.WriteFile(artifact, []byte("verified artifact\n"), 0o600))
	digest := artifactSHA256Hex(t, artifact)
	const stepType = "https://aflock.ai/attestations/git/v0.1"
	const childType = "https://example.com/child/v1"
	evidence := f.collection(t, "build.att.json", "build", []string{stepType}, fmt.Sprintf(`{"name":"out.bin","digest":{"sha256":%q}}`, digest))
	child := f.writeSigned(t, "child.att.json", intoto.PayloadType, []byte(fmt.Sprintf(`{
		"_type": "https://in-toto.io/Statement/v1",
		"predicateType": %q,
		"subject": [{"name":"out.bin","digest":{"sha256":%q}}],
		"predicate": {"ok": true}
	}`, childType, digest)))

	raw, err := os.ReadFile(f.policy(t, "steps.signed.json", map[string][]string{"build": {stepType}}))
	require.NoError(t, err)
	var env struct {
		Payload []byte `json:"payload"`
	}
	require.NoError(t, json.Unmarshal(raw, &env))
	var doc map[string]any
	require.NoError(t, json.Unmarshal(env.Payload, &doc))
	doc["externalAttestations"] = map[string]any{
		"child": map[string]any{
			"name":          "child",
			"predicateType": childType,
			"functionaries": []any{map[string]any{"type": "publickey", "publickeyid": f.keyID}},
			"required":      true,
		},
	}
	withExternal, err := json.Marshal(doc)
	require.NoError(t, err)
	policyPath := f.writeSigned(t, "external.signed.json", policy.PolicyPredicate, withExternal)

	stdout, stderr, err := f.verify(t, policyPath, "-a", evidence, "-a", child, "-f", artifact)
	require.NoError(t, err, "%s", stderr)
	var v VerifyVerdict
	require.NoError(t, json.Unmarshal([]byte(stdout), &v), stdout)
	require.True(t, v.Passed)
	require.Len(t, v.PassedExternals, 1, stdout)
	require.Equal(t, "child", v.PassedExternals[0].Name)
	require.Len(t, v.PassedExternals[0].References, 1, stdout)
	// The reference is the child envelope, never the step collection that also passed.
	require.Contains(t, v.PassedExternals[0].References[0], "child.att.json", stdout)
}

// The report lists only passed envelopes, sorted, by external name, and drops an external with none.
func TestPassedExternalsReport(t *testing.T) {
	pass := func(ref string) policy.PassedExternal {
		return policy.PassedExternal{Envelope: source.StatementEnvelope{Envelope: dsse.Envelope{Payload: []byte("x")}, Reference: ref}}
	}
	got := passedExternalsReport(map[string]policy.ExternalResult{
		"z":       {Passed: []policy.PassedExternal{pass("b"), pass("a"), pass("a")}},
		"a":       {Passed: []policy.PassedExternal{pass("c")}, Rejected: []policy.RejectedExternal{{Envelope: source.StatementEnvelope{Reference: "rejected"}}}},
		"none":    {Rejected: []policy.RejectedExternal{{Envelope: source.StatementEnvelope{Reference: "r"}}}},
		"skipped": {Skipped: true},
		"noref":   {Passed: []policy.PassedExternal{pass("")}},
	})
	require.Equal(t, []PassedExternalReport{
		{Name: "a", References: []string{"c"}},
		{Name: "z", References: []string{"a", "b"}},
	}, got)
	require.Nil(t, passedExternalsReport(nil))
}

// testEmailVerifier is an x509 verifier for a leaf, issued by a throwaway CA, whose SANs are emails.
func testEmailVerifier(t *testing.T, emails ...string) cryptoutil.Verifier {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		EmailAddresses: emails, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &key.PublicKey, caKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	v, err := cryptoutil.NewX509Verifier(leaf, nil, []*x509.Certificate{ca}, now)
	require.NoError(t, err)
	return v
}

// A passing envelope names the emails of the certificates the policy admitted as its signer, so a
// caller can record who approved without fetching and re-verifying the envelope. Only admitted
// signers count: a passing envelope with no x509 signer names none.
func TestPassedExternalsReportNamesAdmittedSignerEmails(t *testing.T) {
	pass := func(ref string, signers ...cryptoutil.Verifier) policy.PassedExternal {
		return policy.PassedExternal{Envelope: source.StatementEnvelope{Reference: ref}, Signers: signers}
	}
	got := passedExternalsReport(map[string]policy.ExternalResult{
		"code-review": {Passed: []policy.PassedExternal{
			pass("b", testEmailVerifier(t, "colek42@gmail.com")),
			pass("a"),
		}},
	})
	require.Equal(t, []PassedExternalReport{{
		Name:       "code-review",
		References: []string{"a", "b"},
		Signers:    []PassedSignerReport{{Reference: "b", Emails: []string{"colek42@gmail.com"}}},
	}}, got)
}
