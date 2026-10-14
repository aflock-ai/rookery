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

package cli

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/signer"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	filesigner "github.com/aflock-ai/rookery/plugins/signers/file"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCheckSignerCount(t *testing.T) {
	for _, tc := range []struct {
		n           int
		countersign bool
		want        string
	}{
		{0, false, "no signers found"},
		{0, true, "no signers found"},
		{1, false, ""},
		{2, false, "only one signer is supported"},
		{1, true, "--countersign needs at least two signers"},
		{2, true, ""},
		{3, true, ""},
	} {
		err := checkSignerCount(tc.n, tc.countersign)
		if tc.want == "" {
			assert.NoError(t, err, "n=%d countersign=%v", tc.n, tc.countersign)
			continue
		}
		require.Error(t, err, "n=%d countersign=%v", tc.n, tc.countersign)
		assert.Contains(t, err.Error(), tc.want)
	}
	assert.Contains(t, onlyOneSignerError().Error(), "--countersign", "the refusal must name the opt-in")
}

const environmentType = "https://aflock.ai/attestations/environment/v0.1"

// countersignFixture is a local key plus the platform's keyless path (a fake
// Fulcio behind a real-shaped token) and an RFC 3161 TSA: the Adobe shape of
// "job identity signs, our own key countersigns".
type countersignFixture struct {
	dir      string
	fulcio   *fakeFulcio
	tsa      *testTSA
	tsaURL   string
	keyPath  string
	key      *ecdsa.PrivateKey
	keyID    string
	artifact string
}

func newCountersignFixture(t *testing.T) *countersignFixture {
	t.Helper()
	sandboxVerifyEnv(t)
	t.Setenv("CILOCK_NO_EMBEDDED_TRUST", "1")
	f := &countersignFixture{dir: t.TempDir()}
	f.fulcio = newFakeFulcio(t, nil)
	f.tsa = newTestTSA(t, time.Now(), nil, nil)
	srv := httptest.NewServer(f.tsa.handler(t, time.Time{}))
	t.Cleanup(srv.Close)
	f.tsaURL = srv.URL

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	f.keyPath = filepath.Join(f.dir, "countersign.pem")
	require.NoError(t, os.WriteFile(f.keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	f.key = key
	f.keyID, err = cryptoutil.NewECDSAVerifier(&key.PublicKey, crypto.SHA256).KeyID()
	require.NoError(t, err)

	f.artifact = filepath.Join(f.dir, "app.tar.gz")
	require.NoError(t, os.WriteFile(f.artifact, []byte("release archive"), 0o600))
	return f
}

// signers loads the providers the CLI would resolve for the given set.
func (f *countersignFixture) signers(t *testing.T, providers ...string) []cryptoutil.Signer {
	t.Helper()
	token := unverifiedJWT(t, map[string]any{"email": "alice@acme.com", "exp": time.Now().Add(time.Hour).Unix()})
	opts := staticFulcioSignerOptions(f.fulcio.URL, &token)
	opts["file"] = []func(signer.SignerProvider) (signer.SignerProvider, error){func(sp signer.SignerProvider) (signer.SignerProvider, error) {
		fsp, ok := sp.(filesigner.FileSignerProvider)
		if !ok {
			return nil, fmt.Errorf("not a file signer provider")
		}
		filesigner.WithKeyPath(f.keyPath)(&fsp)
		return fsp, nil
	}}
	set := map[string]struct{}{}
	for _, p := range providers {
		set[p] = struct{}{}
	}
	s, err := loadSigners(context.Background(), opts, options.KMSSignerProviderOptions{}, set)
	require.NoError(t, err)
	require.Len(t, s, len(providers))
	return s
}

// collection is a collection statement whose subject is the artifact.
func (f *countersignFixture) collection(t *testing.T) []byte {
	t.Helper()
	body, err := os.ReadFile(f.artifact)
	require.NoError(t, err)
	sum := sha256.Sum256(body)
	stmt := map[string]any{
		"_type":         "https://in-toto.io/Statement/v0.1",
		"subject":       []map[string]any{{"name": "app.tar.gz", "digest": map[string]string{"sha256": hex.EncodeToString(sum[:])}}},
		"predicateType": attestation.CollectionType,
		"predicate": map[string]any{"name": "build", "attestations": []any{map[string]any{
			"type":        environmentType,
			"attestation": map[string]any{"os": "linux", "hostname": "builder", "username": "ci"},
		}}},
	}
	out, err := json.Marshal(stmt)
	require.NoError(t, err)
	return out
}

// policy writes a policy whose build step requires both the keyless identity
// and the countersigning key, signed by a separate policy key. It returns the
// path and the verifier for the policy signature.
func (f *countersignFixture) policy(t *testing.T, threshold int) (string, cryptoutil.Verifier) {
	t.Helper()
	pubDER, err := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
	require.NoError(t, err)
	body := map[string]any{
		"expires":              time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"roots":                map[string]any{"fulcio": map[string]any{"certificate": certPEM(t, f.fulcio.CA)}},
		"timestampauthorities": map[string]any{"tsa": map[string]any{"certificate": certPEM(t, f.tsa.Root)}},
		"publickeys": map[string]any{f.keyID: map[string]any{
			"keyid": f.keyID,
			"key":   pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}),
		}},
		"steps": map[string]any{"build": map[string]any{
			"name":      "build",
			"threshold": threshold,
			"functionaries": []any{
				map[string]any{"type": "root", "certConstraint": map[string]any{
					"commonname": "*", "dnsnames": []string{"*"}, "emails": []string{"alice@acme.com"},
					"organizations": []string{"*"}, "uris": []string{"*"}, "roots": []string{"fulcio"},
				}},
				map[string]any{"type": "publickey", "publickeyid": f.keyID},
			},
			"attestations": []any{map[string]any{"type": environmentType}},
		}},
	}
	raw, err := json.Marshal(body)
	require.NoError(t, err)

	policyKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	env, err := dsse.Sign("https://witness.testifysec.com/policy/v0.1", bytes.NewReader(raw),
		dsse.SignWithSigners(cryptoutil.NewECDSASigner(policyKey, crypto.SHA256)))
	require.NoError(t, err)
	envBytes, err := json.Marshal(env)
	require.NoError(t, err)
	p := filepath.Join(f.dir, fmt.Sprintf("policy-%d.json", threshold))
	require.NoError(t, os.WriteFile(p, envBytes, 0o600))
	return p, cryptoutil.NewECDSAVerifier(&policyKey.PublicKey, crypto.SHA256)
}

func (f *countersignFixture) sign(t *testing.T, countersign bool, signers []cryptoutil.Signer) (string, error) {
	t.Helper()
	out := filepath.Join(f.dir, fmt.Sprintf("build-%d-%v.att.json", len(signers), countersign))
	so := options.SignOptions{
		DataType:         intoto.PayloadType,
		OutFilePath:      out,
		TimestampServers: []string{f.tsaURL},
		Countersign:      countersign,
	}
	return out, signBytes(context.Background(), so, f.collection(t), signers...)
}

func (f *countersignFixture) verify(t *testing.T, policyPath string, policyVerifier cryptoutil.Verifier, attestation string) error {
	t.Helper()
	return runVerify(context.Background(), options.VerifyOptions{
		PolicyFilePath:       policyPath,
		AttestationFilePaths: []string{attestation},
		ArtifactFilePath:     f.artifact,
		NoEmbeddedTrust:      true,
	}, []cryptoutil.Verifier{policyVerifier}, nil, false)
}

func readEnvelope(t *testing.T, path string) dsse.Envelope {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var env dsse.Envelope
	require.NoError(t, json.Unmarshal(raw, &env))
	return env
}

// TestCountersign_EndToEnd signs one collection with a local key and the
// keyless platform certificate, then verifies it against a 2-of-2 policy.
func TestCountersign_EndToEnd(t *testing.T) {
	f := newCountersignFixture(t)

	both := f.signers(t, "file", "fulcio")
	_, err := f.sign(t, false, both)
	require.ErrorContains(t, err, "only one signer is supported", "two signers without --countersign must still be refused")

	attestation, err := f.sign(t, true, both)
	require.NoError(t, err)
	env := readEnvelope(t, attestation)
	require.Len(t, env.Signatures, 2)
	withCert := 0
	for i, sig := range env.Signatures {
		require.Len(t, sig.Timestamps, 1, "signature %d must carry its own timestamp", i)
		if len(sig.Certificate) > 0 {
			withCert++
		}
	}
	assert.Equal(t, 1, withCert, "exactly one signature is the keyless certificate")

	policy2, pv2 := f.policy(t, 2)
	require.NoError(t, f.verify(t, policy2, pv2, attestation), "both functionaries signed")

	// The local key alone, through the default single-signer path, does not
	// satisfy the 2-of-2 step.
	single, err := f.sign(t, false, f.signers(t, "file"))
	require.NoError(t, err)
	// The rejection reason (ErrFunctionaryThresholdNotMet, naming
	// functionaries[0]) is logged per collection; its text is pinned in
	// attestation/policy/threshold_test.go.
	require.ErrorContains(t, f.verify(t, policy2, pv2, single), "policy verification failed")

	// The same single signature passes the default any-one policy: nothing
	// changes for a policy that does not ask for a threshold.
	policy0, pv0 := f.policy(t, 0)
	require.NoError(t, f.verify(t, policy0, pv0, single))
}

// TestRunCountersign signs a `cilock run` collection with both signers and
// timestamps each signature.
func TestRunCountersign(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("wraps `true`; signing is platform-independent")
	}
	f := newCountersignFixture(t)
	both := f.signers(t, "file", "fulcio")
	run := func(countersign bool, signers []cryptoutil.Signer) (string, error) {
		out := filepath.Join(f.dir, fmt.Sprintf("run-%d-%v.json", len(signers), countersign))
		ro := options.RunOptions{
			StepName:           "build",
			OutFilePath:        out,
			TimestampServers:   []string{f.tsaURL},
			Countersign:        countersign,
			NoDefaultAttestors: []string{"product"},
		}
		return out, runRun(context.Background(), ro, []string{"true"}, nil, map[string]struct{}{"file": {}, "fulcio": {}}, signers...)
	}

	_, err := run(false, both)
	require.ErrorContains(t, err, "only one signer is supported")
	_, err = run(true, f.signers(t, "file"))
	require.ErrorContains(t, err, "--countersign needs at least two signers")

	out, err := run(true, both)
	require.NoError(t, err)
	env := readEnvelope(t, out)
	require.Len(t, env.Signatures, 2)
	for i, sig := range env.Signatures {
		require.Len(t, sig.Timestamps, 1, "signature %d must carry its own timestamp", i)
	}
}
