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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/slsa"
	inclusionproof "github.com/aflock-ai/rookery/plugins/attestors/inclusion-proof"
	"github.com/stretchr/testify/require"
)

// A signed VSA is a statement that each of its subjects passed the policy.
// cilock verify used to put every --subjects digest into the VSA subject set
// while treating those digests only as search seeds, so
//
//	cilock verify -f app.war --subjects sha256:<anything> --vsa-outfile vsa.json
//
// signed PASSED for <anything> (Adobe POC finding F17). With --vsa-outfile,
// every subject the VSA would name must now be a subject or a root-verified
// product of a passed step; otherwise verify fails and writes no VSA.
func TestVerifyVSARefusesUnboundSubjects(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := cryptoutil.NewSigner(key, cryptoutil.SignWithHash(crypto.SHA256))
	require.NoError(t, err)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	keyID, err := verifier.KeyID()
	require.NoError(t, err)
	pub, err := verifier.Bytes()
	require.NoError(t, err)

	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	state, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	t.Setenv("CILOCK_STATE_DIR", state)
	t.Setenv("CILOCK_SKIP_VERSION_CHECK", "1")
	t.Setenv("CILOCK_NO_TELEMETRY", "1")

	writeFile := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}
	sign := func(name string, stmt any) string {
		payload, err := json.Marshal(stmt)
		require.NoError(t, err)
		env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload), dsse.SignWithSigners(signer))
		require.NoError(t, err)
		raw, err := json.Marshal(env)
		require.NoError(t, err)
		return writeFile(name, raw)
	}

	// The build PRODUCES built.bin; the deploy step only CONSUMES input.bin.
	// Each commits its files in a Merkle tree, and -f bridges a file into it.
	built := writeFile("built.bin", []byte("the artifact the build produced\n"))
	input := writeFile("input.bin", []byte("an input the deploy step read\n"))
	otherBuild := writeFile("other.bin", []byte("an artifact from a build nobody presented\n"))
	builtHex, inputHex, otherHex := artifactSHA256Hex(t, built), artifactSHA256Hex(t, input), artifactSHA256Hex(t, otherBuild)

	collection := func(name, step, kind, fileHex string) {
		ref, body, err := fileinventory.Encode(kind, "walk", []fileinventory.Entry{{Path: filepath.Base(name), FileDigest: fileHex}})
		require.NoError(t, err)
		side, err := inclusionproof.BuildSidecar(kind, map[string]string{filepath.Base(name): fileHex})
		require.NoError(t, err)
		tp := "https://aflock.ai/attestations/" + kind + "/v0.3"
		sign(step+".json", map[string]any{
			"_type": intoto.StatementType, "predicateType": collectionPredicateURI,
			"subject": []any{
				map[string]any{"name": tp + "/tree:" + kind + "s", "digest": map[string]string{"sha256": side.MerkleRoot}},
			},
			"predicate": map[string]any{"name": step, "attestations": []any{map[string]any{
				"type": tp, "starttime": "2026-01-01T00:00:00Z", "endtime": "2026-01-01T00:00:01Z",
				"attestation": map[string]any{"merkleRoot": side.MerkleRoot, "treeSize": 1, "hashAlgorithm": "sha256", "construction": "RFC6962", "inventory": ref},
			}}},
		})
		sign(step+".json-inventory.json", map[string]any{"_type": intoto.StatementType, "predicateType": fileinventory.Type, "predicate": json.RawMessage(body)})
	}
	collection("built.bin", "build", "product", builtHex)
	collection("input.bin", "deploy", "material", inputHex)

	// A promote step that consumed no files and pulled a base image, shaped
	// as the material and docker attestors name their subjects. An empty
	// material tree's root is the RFC 6962 empty root, sha256(""), which is
	// also the digest of every empty file: `-f <empty file>` bound to it and
	// signed a PASSED VSA (cd run 38968076045). The base image digest is a
	// docker materialdigest: subject, something the step consumed.
	empty := writeFile("empty", nil)
	emptyHex := artifactSHA256Hex(t, empty)
	baseImage := strings.Repeat("ba5e", 16)
	// Someone else's public image. A step can name its manifest digest as an
	// oci imagemanifest: subject by holding a copy of the manifest, so that
	// subject is lookup-only and never proof the step built the image.
	victimImage := strings.Repeat("f1c7", 16)
	materialType := "https://aflock.ai/attestations/material/v0.3"
	sign("promote.json", map[string]any{
		"_type": intoto.StatementType, "predicateType": collectionPredicateURI,
		"subject": []any{
			map[string]any{"name": materialType + "/tree:materials", "digest": map[string]string{"sha256": emptyHex}},
			map[string]any{"name": "https://aflock.ai/attestations/docker/v0.1/materialdigest:" + baseImage, "digest": map[string]string{"sha256": baseImage}},
			map[string]any{"name": "https://aflock.ai/attestations/oci/v0.1/imagemanifest:sha256:" + victimImage, "digest": map[string]string{"sha256": victimImage}},
		},
		"predicate": map[string]any{"name": "promote", "attestations": []any{map[string]any{
			"type": materialType, "starttime": "2026-01-01T00:00:00Z", "endtime": "2026-01-01T00:00:01Z",
			"attestation": map[string]any{"merkleRoot": emptyHex, "treeSize": 0, "hashAlgorithm": "sha256", "construction": "RFC6962", "leaves": []any{}},
		}}},
	})

	// One policy per step, so each case is judged on one kind of evidence.
	writePolicy := func(step, kind string) string {
		pol := policy.Policy{
			Expires:    metav1.NewTime(time.Now().Add(time.Hour)),
			PublicKeys: map[string]policy.PublicKey{keyID: {KeyID: keyID, Key: pub}},
			Steps: map[string]policy.Step{step: {
				Name:          step,
				Functionaries: []policy.Functionary{{Type: "publickey", PublicKeyID: keyID}},
				Attestations:  []policy.Attestation{{Type: "https://aflock.ai/attestations/" + kind + "/v0.3"}},
			}},
		}
		policyJSON, err := json.Marshal(pol)
		require.NoError(t, err)
		env, err := dsse.Sign(policy.PolicyPredicate, bytes.NewReader(policyJSON), dsse.SignWithSigners(signer))
		require.NoError(t, err)
		raw, err := json.Marshal(env)
		require.NoError(t, err)
		return writeFile(step+"-policy.json", raw)
	}
	buildPolicy, deployPolicy := writePolicy("build", "product"), writePolicy("deploy", "material")
	promotePolicy := writePolicy("promote", "material")

	pubPath := writeFile("key.pub", pub)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPath := writeFile("key.pem", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	zero := "sha256:" + strings.Repeat("0", 64)

	for _, tc := range []struct {
		name   string
		policy string
		args   []string
		vsa    bool
		// wantErr names the subject the refusal must name; empty means pass.
		wantErr string
		// wantSubjects are the digests the signed PASSED VSA must name.
		wantSubjects []string
	}{
		{name: "built artifact", policy: buildPolicy, args: []string{"-f", built}, vsa: true,
			wantSubjects: []string{builtHex}},
		{name: "built artifact also named by digest", policy: buildPolicy, args: []string{"-f", built, "--subjects", "sha256:" + builtHex}, vsa: true,
			wantSubjects: []string{builtHex, builtHex}},
		{name: "F17: unbound zero digest rides the real evidence", policy: buildPolicy, args: []string{"-f", built, "--subjects", zero}, vsa: true,
			wantErr: zero},
		{name: "digest from a build nobody presented", policy: buildPolicy, args: []string{"-f", built, "--subjects", "sha256:" + otherHex}, vsa: true,
			wantErr: "sha256:" + otherHex},
		{name: "digest named only as a material", policy: deployPolicy, args: []string{"-f", input}, vsa: true,
			wantErr: "sha256:" + inputHex},
		{name: "material digest also by --subjects", policy: deployPolicy, args: []string{"-f", input, "--subjects", "sha256:" + inputHex}, vsa: true,
			wantErr: "sha256:" + inputHex},
		{name: "no subjects at all", policy: buildPolicy, vsa: true, wantErr: "subject"},
		{name: "empty file against an empty material tree", policy: promotePolicy, args: []string{"-f", empty}, vsa: true,
			wantErr: "sha256:" + emptyHex},
		{name: "material tree root by --subjects", policy: deployPolicy, args: []string{"--subjects", "sha256:" + materialRoot(t, "input.bin", inputHex)}, vsa: true,
			wantErr: "sha256:" + materialRoot(t, "input.bin", inputHex)},
		{name: "base image the step consumed", policy: promotePolicy, args: []string{"--subjects", "sha256:" + baseImage}, vsa: true,
			wantErr: "sha256:" + baseImage},
		{name: "copied public manifest", policy: promotePolicy, args: []string{"--subjects", "sha256:" + victimImage}, vsa: true,
			wantErr: "sha256:" + victimImage},
		// Without --vsa-outfile nothing is signed: --subjects stay search seeds
		// and an unbound one keeps its informational "did NOT match" note, and
		// a file bound as a material still verifies.
		{name: "unbound seed without a VSA keeps seed semantics", policy: buildPolicy, args: []string{"-f", built, "--subjects", zero}},
		{name: "material without a VSA still verifies", policy: deployPolicy, args: []string{"-f", input}},
		// sha256("") names every empty file and every empty tree, so it
		// binds nothing, with or without a VSA.
		{name: "empty file without a VSA", policy: promotePolicy, args: []string{"-f", empty}, wantErr: "sha256:" + emptyHex},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vsaPath := filepath.Join(t.TempDir(), "vsa.json")
			args := append([]string{"-p", tc.policy, "-k", pubPath, "-a", filepath.Join(dir, "build.json"), "-a", filepath.Join(dir, "deploy.json"),
				"-a", filepath.Join(dir, "promote.json"), "--platform-url", "", "--enable-archivista=false", "--no-embedded-trust"}, tc.args...)
			if tc.vsa {
				args = append(args, "--vsa-outfile", vsaPath, "--signer-file-key-path", keyPath)
			}
			cmd := VerifyCmd()
			cmd.SetArgs(args)
			err := cmd.ExecuteContext(t.Context())
			if tc.wantErr != "" {
				require.Error(t, err)
				require.ErrorContains(t, err, tc.wantErr)
				_, statErr := os.Stat(vsaPath)
				require.ErrorIs(t, statErr, os.ErrNotExist, "no VSA may be signed for a subject the evidence does not bind")
				return
			}
			require.NoError(t, err)
			if !tc.vsa {
				return
			}
			env, err := loadEnvelopeFromFile(vsaPath)
			require.NoError(t, err)
			_, err = env.Verify(dsse.VerifyWithVerifiers(verifier))
			require.NoError(t, err)
			var stmt intoto.Statement
			require.NoError(t, json.Unmarshal(env.Payload, &stmt))
			var vsa slsa.VerificationSummary
			require.NoError(t, json.Unmarshal(stmt.Predicate, &vsa))
			require.Equal(t, slsa.PassedVerificationResult, vsa.VerificationResult)
			var got []string
			for _, s := range stmt.Subject {
				for _, h := range s.Digest {
					got = append(got, h)
				}
			}
			require.ElementsMatch(t, tc.wantSubjects, got)
		})
	}
}

// materialRoot is the Merkle root a one-file material tree commits to.
func materialRoot(t *testing.T, name, fileHex string) string {
	t.Helper()
	side, err := inclusionproof.BuildSidecar("material", map[string]string{name: fileHex})
	require.NoError(t, err)
	return side.MerkleRoot
}
