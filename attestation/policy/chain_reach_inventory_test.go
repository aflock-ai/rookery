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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/merkle"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const productV03 = "https://aflock.ai/attestations/product/v0.3"

func signStatement(t *testing.T, f *invFixture, stmt intoto.Statement) dsse.Envelope {
	t.Helper()
	payload, err := json.Marshal(stmt)
	require.NoError(t, err)
	env, err := dsse.Sign("application/vnd.in-toto+json", strings.NewReader(string(payload)), dsse.SignWithSigners(f.signer))
	require.NoError(t, err)
	return env
}

// compactBuild is the Maven shape: the same WAR bytes at two paths, so the
// product attestor detaches its file list into an inventory companion and the
// signed predicate carries only the root and a reference to it.
func compactBuild(t *testing.T, f *invFixture, paths ...string) (build, inventory source.CollectionEnvelope, war string) {
	t.Helper()
	sum := sha256.Sum256([]byte("sekhmet-sample.war"))
	war = hex.EncodeToString(sum[:])
	prehash := sha256.Sum256(sum[:])
	tree, err := merkle.NewTree([][]byte{prehash[:]})
	require.NoError(t, err)
	root := hex.EncodeToString(tree.Root())

	entries := make([]fileinventory.Entry, 0, len(paths))
	for _, p := range paths {
		entries = append(entries, fileinventory.Entry{Path: p, FileDigest: war})
	}
	ref, body, err := fileinventory.Encode("product", "walk", entries)
	require.NoError(t, err)
	pred, err := json.Marshal(map[string]any{"merkleRoot": root, "treeSize": 1, "hashAlgorithm": "sha256", "construction": "RFC6962", "inventory": ref})
	require.NoError(t, err)

	coll := attestation.Collection{Name: "build", Attestations: []attestation.CollectionAttestation{{
		Type: productV03, Attestation: attestation.NewRawAttestation(productV03, pred),
	}}}
	collJSON, err := json.Marshal(coll)
	require.NoError(t, err)
	build = source.CollectionEnvelope{Reference: "build-compact", Envelope: signStatement(t, f, intoto.Statement{
		Type:          "https://in-toto.io/Statement/v0.1",
		PredicateType: attestation.CollectionType,
		Subject:       []intoto.Subject{{Name: productV03 + "/tree:products", Digest: map[string]string{"sha256": root}}},
		Predicate:     collJSON,
	})}

	bodySum := sha256.Sum256(body)
	inventory = source.CollectionEnvelope{Reference: "build-compact.inventory", Envelope: signStatement(t, f, intoto.Statement{
		Type:          "https://in-toto.io/Statement/v0.1",
		PredicateType: fileinventory.Type,
		Subject:       []intoto.Subject{{Name: "inventory", Digest: map[string]string{"sha256": hex.EncodeToString(bodySum[:])}}},
		Predicate:     body,
	})}
	return build, inventory, war
}

func compactPolicy(f *invFixture) Policy {
	return Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, PublicKeys: f.publicKeys(), Steps: map[string]Step{
		"build": {Name: "build", Attestations: []Attestation{{Type: productV03}}, Functionaries: []Functionary{f.functionary()}},
		"push":  {Name: "push", Attestations: []Attestation{{Type: chainType}}, Functionaries: []Functionary{f.functionary()}, ArtifactsFrom: []string{"build"}},
	}}
}

func compactVerify(t *testing.T, f *invFixture, corpus []source.CollectionEnvelope) (bool, map[string]StepResult, error) {
	t.Helper()
	mem := source.NewMemorySource()
	for _, e := range corpus {
		require.NoError(t, mem.LoadEnvelope(e.Reference, e.Envelope))
	}
	vs := source.NewVerifiedSource(mem, dsse.VerifyWithVerifiers(f.verifier))
	return compactPolicy(f).Verify(context.Background(), WithVerifiedSource(vs), WithSubjectDigests([]string{chImage}),
		WithInventoryLookup(source.InventoryLookup(context.Background(), mem)))
}

// The image digest alone reaches a build whose product list is a detached
// inventory, with the inventory held to the build's signed reference and root.
func TestChainReach_DetachedProductInventoryIsAProducer(t *testing.T) {
	f := newInvFixture(t)
	build, inventory, war := compactBuild(t, f, "target/sekhmet-sample.war", "target/sekhmet/WEB-INF/lib/sekhmet-sample.war")
	push := chainColl(t, f, "push-1", "push", chImage, map[string]string{"target/sekhmet-sample.war": war}, nil)

	pass, results, err := compactVerify(t, f, []source.CollectionEnvelope{build, inventory, push})
	require.NoError(t, err)
	assert.True(t, pass, "results: %+v", results)
	assert.Equal(t, []string{"build-compact"}, chainPassedRefs(results["build"]))

	// Without the companion the file list is unknown: no producer, FAIL.
	pass, results, err = compactVerify(t, f, []source.CollectionEnvelope{build, push})
	require.NoError(t, err)
	assert.False(t, pass)
	assert.Empty(t, results["build"].Passed)
}
