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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/stretchr/testify/require"
)

// TestVerifyAlgorithmCutoffDecidesThePolicySigner: past the cutoff a policy
// signed by a P-256 key verifies only on a pinned record made before the
// cutoff over the exact policy bytes read (#25825). The step's signer is a
// live Ed25519 key, so the policy's signer alone decides. A record that was read
// and does not carry it is a denial (exit 1); a 403 or 503 is no verdict
// (exit 2) and writes no VSA.
func TestVerifyAlgorithmCutoffDecidesThePolicySigner(t *testing.T) { //nolint:funlen
	now := time.Now().UTC()
	cutoff := now.Add(-24 * time.Hour)
	keyOf := func(s cryptoutil.Signer) (string, []byte) {
		v, err := s.Verifier()
		require.NoError(t, err)
		kid, err := v.KeyID()
		require.NoError(t, err)
		pub, err := v.Bytes()
		require.NoError(t, err)
		return kid, pub
	}
	// The step's signer is a live Ed25519 key, so the policy's P-256 signer
	// alone meets the cutoff.
	_, stepKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	stepSigner := cryptoutil.NewED25519Signer(stepKey)
	stepKeyID, stepPub := keyOf(stepSigner)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	policySigner := cryptoutil.NewECDSASigner(p256, crypto.SHA256)
	_, policyPub := keyOf(policySigner)

	artifact := []byte("release archive")
	sum := sha256.Sum256(artifact)
	artifactDigest := hex.EncodeToString(sum[:])
	stmt, err := json.Marshal(map[string]any{
		"_type":         intoto.StatementType,
		"subject":       []map[string]any{{"name": "app.tar.gz", "digest": map[string]string{"sha256": artifactDigest}}},
		"predicateType": attestation.CollectionType,
		"predicate": map[string]any{"name": "build", "attestations": []any{map[string]any{
			"type":        environmentType,
			"attestation": map[string]any{"os": "linux", "hostname": "builder", "username": "ci"},
		}}},
	})
	require.NoError(t, err)
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(stmt), dsse.SignWithSigners(stepSigner))
	require.NoError(t, err)
	stored, err := json.Marshal(env)
	require.NoError(t, err)
	gitoid := evidenceseal.GitoidOf(stored).String()

	pol := policy.Policy{
		Expires:    metav1.NewTime(now.Add(time.Hour)),
		PublicKeys: map[string]policy.PublicKey{stepKeyID: {KeyID: stepKeyID, Key: stepPub}},
		Steps: map[string]policy.Step{"build": {Name: "build",
			Functionaries: []policy.Functionary{{Type: "publickey", PublicKeyID: stepKeyID}},
			Attestations:  []policy.Attestation{{Type: environmentType}}}},
	}
	policyBytes, err := json.Marshal(pol)
	require.NoError(t, err)
	policyEnv, err := dsse.Sign(policy.PolicyPredicate, bytes.NewReader(policyBytes), dsse.SignWithSigners(policySigner))
	require.NoError(t, err)
	// Indented, so a verifier that re-marshalled the decoded policy would name
	// other bytes than the record does.
	policyRaw, err := json.MarshalIndent(policyEnv, "", "  ")
	require.NoError(t, err)
	policyCompact, err := json.Marshal(policyEnv)
	require.NoError(t, err)
	policyGitoid := evidenceseal.GitoidOf(policyRaw).String()

	keyDir := t.TempDir()
	csKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	cs, err := evidenceseal.NewFileSigner(writeKeyPEM(t, keyDir, "cs.pem", csKey))
	require.NoError(t, err)
	csSPKI, err := x509.MarshalPKIXPublicKey(&csKey.PublicKey)
	require.NoError(t, err)
	pin := evidenceseal.KeySHA256(csSPKI)
	otherKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	other, err := evidenceseal.NewFileSigner(writeKeyPEM(t, keyDir, "other.pem", otherKey))
	require.NoError(t, err)
	record := func(s evidenceseal.Signer, envelope []byte, createdAt time.Time) evidenceseal.Countersignature {
		rec, err := evidenceseal.Countersign(t.Context(), s, envelope, createdAt, now)
		require.NoError(t, err)
		return rec
	}
	before := cutoff.Add(-24 * time.Hour)

	for _, tc := range []struct {
		mode   string
		status int
		recs   []evidenceseal.Countersignature
		code   int
	}{
		{mode: "covered", status: 200, recs: []evidenceseal.Countersignature{record(cs, policyRaw, before)}},
		{mode: "none", status: 200, code: ExitDenied},
		{mode: "after-cutoff", status: 200, recs: []evidenceseal.Countersignature{record(cs, policyRaw, cutoff.Add(time.Second))}, code: ExitDenied},
		{mode: "other-bytes", status: 200, recs: []evidenceseal.Countersignature{record(cs, policyCompact, before)}, code: ExitDenied},
		{mode: "unpinned", status: 200, recs: []evidenceseal.Countersignature{record(other, policyRaw, before)}, code: ExitDenied},
		{mode: "403", status: 403, code: ExitError},
		{mode: "503", status: 503, code: ExitError},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			sandboxVerifyEnv(t)
			dir := t.TempDir()
			write := func(name string, data []byte) string {
				p := filepath.Join(dir, name)
				require.NoError(t, os.WriteFile(p, data, 0o600))
				return p
			}
			var policyReads, stepReads atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/query":
					q, _ := io.ReadAll(r.Body)
					edges := []any{}
					if bytes.Contains(q, []byte(artifactDigest)) {
						edges = append(edges, map[string]any{"node": map[string]string{"gitoidSha256": gitoid}})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"dsses": map[string]any{"edges": edges}}})
				case "/download/" + gitoid:
					_, _ = w.Write(stored)
				case evidenceseal.DeliveryPath + gitoid:
					stepReads.Add(1)
					_ = json.NewEncoder(w).Encode(evidenceseal.Delivery{Countersignatures: []evidenceseal.Countersignature{}})
				case evidenceseal.DeliveryPath + policyGitoid:
					policyReads.Add(1)
					if tc.status != http.StatusOK {
						w.WriteHeader(tc.status)
						return
					}
					recs := tc.recs
					if recs == nil {
						recs = []evidenceseal.Countersignature{}
					}
					_ = json.NewEncoder(w).Encode(evidenceseal.Delivery{Countersignatures: recs})
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)
			vsaPath := filepath.Join(dir, "vsa.json")
			cmd := VerifyCmd()
			cmd.SetArgs([]string{write("app.tar.gz", artifact), "-p", write("policy.json", policyRaw), "-k", write("policy.pub", policyPub),
				"--platform-url", "", "--enable-archivista", "--archivista-server", srv.URL, "--archivista-oidc=false",
				"--no-embedded-trust", "--vsa-outfile", vsaPath,
				"--algorithm-retire-after", "ecdsa-p256-sha256=" + cutoff.Format(time.RFC3339), "--countersign-key-sha256", pin})
			err := cmd.ExecuteContext(t.Context())
			require.Equal(t, int64(1), policyReads.Load(), "the policy's records are read once")
			require.Zero(t, stepReads.Load(), "a live step signer reads no records")
			if tc.code == 0 {
				require.NoError(t, err)
				_, statErr := os.Stat(vsaPath)
				require.NoError(t, statErr, "a passing verify writes its VSA")
				return
			}
			var exit *VerifyExitError
			require.True(t, errors.As(err, &exit), "want a VerifyExitError, got %v", err)
			require.Equal(t, tc.code, exit.Code, fmt.Sprint(err))
			require.ErrorIs(t, err, policy.ErrAlgorithmRefused)
			requireNoPassedVSA(t, vsaPath, tc.code == ExitError)
		})
	}
}
