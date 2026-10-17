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
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #13116. judge-api's EntSource (like ArchivistaSource) remembers what it
// already returned within one verify: a repeat search answers only what is
// new. Chained reach re-runs the whole step loop once per hop, and the
// attestationsFrom fixed point once per round, each from empty results. Over
// the shared source the second hop's push search came back empty, the push
// left the verify, and the build it reached was pruned as an orphan: the
// appliance answered FAILED for an image digest that `cilock verify --offline`
// (a MemorySource, which keeps no search state) passed on the same envelopes.

// seenSource mimics EntSource's seen-gitoid exclusion over a MemorySource and
// forks to fresh state the way EntSource.Fork does.
type seenSource struct {
	m    *source.MemorySource
	mu   sync.Mutex
	seen map[string]struct{}
}

func newSeenSource(m *source.MemorySource) *seenSource {
	return &seenSource{m: m, seen: map[string]struct{}{}}
}

func (s *seenSource) Search(ctx context.Context, name string, subjects, atts []string) ([]source.CollectionEnvelope, error) {
	all, err := s.m.Search(ctx, name, subjects, atts)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]source.CollectionEnvelope, 0, len(all))
	for _, ce := range all {
		if _, ok := s.seen[ce.Reference]; ok {
			continue
		}
		out = append(out, ce)
	}
	if !source.IsDiagnosticProbe(subjects) {
		for _, ce := range out {
			s.seen[ce.Reference] = struct{}{}
		}
	}
	return out, nil
}

func (s *seenSource) SearchByPredicateType(ctx context.Context, types, subjects []string) ([]source.StatementEnvelope, error) {
	return s.m.SearchByPredicateType(ctx, types, subjects)
}

func (s *seenSource) ProducerSubjects(ctx context.Context, name string, leaves []source.ProducerLeaf) ([]string, error) {
	return s.m.ProducerSubjects(ctx, name, leaves)
}

func (s *seenSource) Fork() source.Sourcer { return newSeenSource(s.m) }

func seenWrap(m *source.MemorySource) source.Sourcer { return newSeenSource(m) }

func TestChainReach_ImageDigestAloneThroughASeenTrackingSource(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"target/hello.jar": chJar}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"target/hello.jar": chJar}, nil),
	}

	pass, results, err := chainVerify(t, f, chainPolicy(f, false), seenWrap, corpus, chImage)
	require.NoError(t, err)
	assert.True(t, pass, "results: %+v", results)
	assert.Equal(t, []string{"build-1"}, chainPassedRefs(results["build"]))
	assert.Equal(t, []string{"push-1"}, chainPassedRefs(results["push"]))
}

// The F34 shape (#13041) over the same source: the tentative-consumer search
// repeats the push step's own search within one round.
func TestChainReach_TentativeConsumerThroughASeenTrackingSource(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
	}

	pass, results, err := chainVerify(t, f, f34Policy(f), seenWrap, corpus, chImage)
	require.NoError(t, err)
	assert.True(t, pass, "results: %+v", results)
	assert.Equal(t, []string{"build-1"}, chainPassedRefs(results["build"]))
	assert.Equal(t, []string{"push-1"}, chainPassedRefs(results["push"]))
}

// Re-reading the corpus each hop must not admit anything the chain does not
// link: a build that produced other bytes still fails, and so does a build
// that only consumed the jar.
func TestChainReach_SeenTrackingSourceStillRefusesWhatTheChainDoesNotLink(t *testing.T) {
	for name, corpus := range map[string]func(f *invFixture) []source.CollectionEnvelope{
		"build produced other bytes": func(f *invFixture) []source.CollectionEnvelope {
			return []source.CollectionEnvelope{
				chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"target/hello.jar": chJarBad}),
				chainColl(t, f, "push-1", "push", chImage, map[string]string{"target/hello.jar": chJar}, nil),
			}
		},
		"push consumed bytes a build produced plus bytes it did not": func(f *invFixture) []source.CollectionEnvelope {
			return []source.CollectionEnvelope{
				chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR, "lib.jar": chJar}),
				chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR, "lib.jar": chJarBad}, nil),
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInvFixture(t)
			for _, pol := range []Policy{chainPolicy(f, false), f34Policy(f)} {
				pass, results, err := chainVerify(t, f, pol, seenWrap, corpus(f), chImage)
				require.NoError(t, err)
				assert.False(t, pass)
				assert.Empty(t, results["build"].Passed)
			}
		})
	}
}
