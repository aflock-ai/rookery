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

package source

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	intoto "github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const producerTestType = "https://example.com/attestations/producer-test/v1"

type producerTestAttestor struct {
	Prods    map[string]attestation.Product `json:"products"`
	Root     string                         `json:"root"`
	BadLeafs bool                           `json:"badLeaves"`
}

func (a *producerTestAttestor) Name() string                                 { return "producer-test" }
func (a *producerTestAttestor) Type() string                                 { return producerTestType }
func (a *producerTestAttestor) RunType() attestation.RunType                 { return attestation.ProductRunType }
func (a *producerTestAttestor) Schema() *jsonschema.Schema                   { return nil }
func (a *producerTestAttestor) Attest(*attestation.AttestationContext) error { return nil }
func (a *producerTestAttestor) Products() map[string]attestation.Product     { return a.Prods }
func (a *producerTestAttestor) Subjects() map[string]cryptoutil.DigestSet {
	return map[string]cryptoutil.DigestSet{"tree:products": {cryptoutil.DigestValue{Hash: crypto.SHA256}: a.Root}}
}

func (a *producerTestAttestor) VerifyInlineLeaves() error {
	if a.BadLeafs {
		return errors.New("leaves do not rebuild to the signed root")
	}
	return nil
}

var registerProducerTestOnce sync.Once

func loadProducerCollection(t *testing.T, s *MemorySource, ref, step, root string, bad bool, prods map[string]string) {
	t.Helper()
	registerProducerTestOnce.Do(func() {
		attestation.RegisterAttestation("producer-test", producerTestType, attestation.ProductRunType,
			func() attestation.Attestor { return &producerTestAttestor{} })
	})
	p := map[string]attestation.Product{}
	for path, d := range prods {
		p[path] = attestation.Product{Digest: cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: d}}
	}
	coll := attestation.Collection{Name: step, Attestations: []attestation.CollectionAttestation{{
		Type:        producerTestType,
		Attestation: &producerTestAttestor{Prods: p, Root: root, BadLeafs: bad},
	}}}
	pred, err := json.Marshal(coll)
	require.NoError(t, err)
	stmt := intoto.Statement{
		Type:          intoto.StatementType,
		PredicateType: attestation.CollectionType,
		Subject:       []intoto.Subject{{Name: "tree:products", Digest: map[string]string{"sha256": root}}},
		Predicate:     pred,
	}
	payload, err := json.Marshal(stmt)
	require.NoError(t, err)
	require.NoError(t, s.LoadEnvelope(ref, dsse.Envelope{Payload: payload, PayloadType: "application/vnd.in-toto+json"}))
}

func TestProducerSubjects(t *testing.T) {
	ctx := context.Background()
	s := NewMemorySource()
	loadProducerCollection(t, s, "build-1", "build", testDigestA, false, map[string]string{"target/app.war": testDigestC})
	loadProducerCollection(t, s, "build-forged", "build", testDigestB, true, map[string]string{"target/app.war": testDigestC})
	loadProducerCollection(t, s, "other-step", "test", testDigestB, false, map[string]string{"target/app.war": testDigestC})

	got, err := s.ProducerSubjects(ctx, "build", []ProducerLeaf{{Path: "target/app.war", SHA256: testDigestC}})
	require.NoError(t, err)
	assert.Equal(t, []string{"sha256:" + testDigestA}, got,
		"only the build whose leaves rebuild to its root, and only the named step, is a producer")

	for name, leaf := range map[string]ProducerLeaf{
		"same digest, other path": {Path: "other/app.war", SHA256: testDigestC},
		"same path, other digest": {Path: "target/app.war", SHA256: testDigestB},
	} {
		got, err := s.ProducerSubjects(ctx, "build", []ProducerLeaf{leaf})
		require.NoError(t, err, name)
		assert.Empty(t, got, name)
	}

	got, err = s.ProducerSubjects(ctx, "build", nil)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestProducerSubjects_VerifiedSourceForwards(t *testing.T) {
	ctx := context.Background()
	s := NewMemorySource()
	loadProducerCollection(t, s, "build-1", "build", testDigestA, false, map[string]string{"app.war": testDigestC})
	leaf := []ProducerLeaf{{Path: "app.war", SHA256: testDigestC}}

	v := NewVerifiedSource(s)
	require.True(t, CanFindProducers(v))
	got, err := v.ProducerSubjects(ctx, "build", leaf)
	require.NoError(t, err)
	assert.Equal(t, []string{"sha256:" + testDigestA}, got)

	without := NewVerifiedSource(searchOnlySource{})
	require.False(t, CanFindProducers(without))
	got, err = without.ProducerSubjects(ctx, "build", leaf)
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestProducerSubjects_MultiSourceUnionsAndFailsWhole(t *testing.T) {
	ctx := context.Background()
	a, b := NewMemorySource(), NewMemorySource()
	loadProducerCollection(t, a, "build-a", "build", testDigestA, false, map[string]string{"app.war": testDigestC})
	loadProducerCollection(t, b, "build-b", "build", testDigestB, false, map[string]string{"app.war": testDigestC})
	loadProducerCollection(t, b, "build-a-copy", "build", testDigestA, false, map[string]string{"app.war": testDigestC})
	leaf := []ProducerLeaf{{Path: "app.war", SHA256: testDigestC}}

	got, err := NewMultiSource(a, searchOnlySource{}, b).ProducerSubjects(ctx, "build", leaf)
	require.NoError(t, err)
	assert.Equal(t, []string{"sha256:" + testDigestA, "sha256:" + testDigestB}, got, "union of the members that can answer, deduplicated")

	got, err = NewMultiSource(a, failingProducerSource{}).ProducerSubjects(ctx, "build", leaf)
	require.Error(t, err, "a member's error after another member answered must not return a partial set")
	assert.Empty(t, got)
}

// A member whose server cannot look producers up is skipped with the sentinel
// carried up, and at every nesting level the seeds the capable members named
// survive it (#13343).
func TestProducerSubjects_UnsupportedMemberKeepsTheOthersSeedsAtAnyDepth(t *testing.T) {
	ctx := context.Background()
	a, b := NewMemorySource(), NewMemorySource()
	loadProducerCollection(t, a, "build-a", "build", testDigestA, false, map[string]string{"app.war": testDigestC})
	loadProducerCollection(t, b, "build-b", "build", testDigestB, false, map[string]string{"app.war": testDigestC})
	leaf := []ProducerLeaf{{Path: "app.war", SHA256: testDigestC}}
	want := []string{"sha256:" + testDigestA, "sha256:" + testDigestB}

	for name, src := range map[string]*MultiSource{
		"flat":                    NewMultiSource(a, unsupportedProducerSource{}, b),
		"unsupported nested":      NewMultiSource(NewMultiSource(a, unsupportedProducerSource{}), b),
		"nested twice":            NewMultiSource(NewMultiSource(NewMultiSource(unsupportedProducerSource{}, a)), b),
		"unsupported outer, both": NewMultiSource(unsupportedProducerSource{}, NewMultiSource(a, b)),
	} {
		got, err := src.ProducerSubjects(ctx, "build", leaf)
		require.ErrorIs(t, err, ErrProducerLookupUnsupported, name)
		assert.Equal(t, want, got, "%s: the capable members' seeds survive the sentinel", name)
		assert.False(t, FindsAllProducers(src), name)
	}

	got, err := NewMultiSource(NewMultiSource(a, unsupportedProducerSource{}), failingProducerSource{}).ProducerSubjects(ctx, "build", leaf)
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrProducerLookupUnsupported), "a real failure still fails the whole answer")
	assert.Empty(t, got)
}

type unsupportedProducerSource struct{ searchOnlySource }

func (unsupportedProducerSource) ProducerSubjects(context.Context, string, []ProducerLeaf) ([]string, error) {
	return nil, ErrProducerLookupUnsupported
}

func (unsupportedProducerSource) ProducerLookupUnsupported() bool { return true }

type failingProducerSource struct{ searchOnlySource }

func (failingProducerSource) ProducerSubjects(context.Context, string, []ProducerLeaf) ([]string, error) {
	return nil, errors.New("index unavailable")
}

type searchOnlySource struct{}

func (searchOnlySource) Search(context.Context, string, []string, []string) ([]CollectionEnvelope, error) {
	return nil, nil
}

func (searchOnlySource) SearchByPredicateType(context.Context, []string, []string) ([]StatementEnvelope, error) {
	return nil, nil
}
