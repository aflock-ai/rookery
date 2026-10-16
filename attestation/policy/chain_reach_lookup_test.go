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
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #13343 (Adobe F7/F34): online `cilock verify` searches
// MultiSource(MemorySource, ArchivistaSource). The MultiSource answers
// ProducerSubjects, so chained reach looked switched on, but the Archivista
// member cannot name producers and was skipped without a word. A build that
// only a consumer's materials could reach then failed as "no passed
// collections present", indistinguishable from a build that was never
// recorded. The rejection now says the source could not look producers up.

const lookupUnavailableText = "cannot look up the producers"

func buildRejectionReasons(results map[string]StepResult) []error {
	out := make([]error, 0, len(results["build"].Rejected))
	for _, r := range results["build"].Rejected {
		out = append(out, r.Reason)
	}
	return out
}

func reasonNamesUnavailableLookup(reasons []error) bool {
	for _, r := range reasons {
		var np ErrNoPassedCollections
		if errors.As(r, &np) && strings.Contains(r.Error(), lookupUnavailableText) {
			return true
		}
	}
	return false
}

func TestChainReach_SourceThatCannotFindProducersSaysSo(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"target/app.war": chWAR}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"target/app.war": chWAR}, nil),
	}
	cases := map[string]func(*source.MemorySource) source.Sourcer{
		// The cilock online shape: an empty -a memory source plus a member
		// that cannot name producers.
		"multi with a member that cannot": func(m *source.MemorySource) source.Sourcer {
			return source.NewMultiSource(source.NewMemorySource(), searchOnly{m})
		},
		"source that cannot": func(m *source.MemorySource) source.Sourcer { return searchOnly{m} },
		"nested multi": func(m *source.MemorySource) source.Sourcer {
			return source.NewMultiSource(source.NewMultiSource(source.NewMemorySource(), searchOnly{m}))
		},
	}
	for name, wrap := range cases {
		t.Run(name, func(t *testing.T) {
			pass, results, err := chainVerify(t, f, chainPolicy(f, false), wrap, corpus, chImage)
			require.NoError(t, err)
			assert.False(t, pass, "seed-only reach cannot pass a build nobody seeded")
			assert.Empty(t, results["build"].Passed)
			assert.True(t, reasonNamesUnavailableLookup(buildRejectionReasons(results)),
				"the build's rejection does not say producers could not be looked up: %v", buildRejectionReasons(results))
		})
	}
}

// The reason is reserved for a source that could not look: a source that can
// name producers and found none, a step no consumer names in artifactsFrom, and
// a caller-seeded verify that passes say nothing about it.
func TestChainReach_UnavailableLookupReasonOnlyWhenTrue(t *testing.T) {
	f := newInvFixture(t)
	push := chainColl(t, f, "push-1", "push", chImage, map[string]string{"target/app.war": chWAR}, nil)
	build := chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"target/app.war": chWAR})

	t.Run("capable source, build never recorded", func(t *testing.T) {
		pass, results, err := chainVerify(t, f, chainPolicy(f, false), nil, []source.CollectionEnvelope{push}, chImage)
		require.NoError(t, err)
		assert.False(t, pass)
		assert.False(t, reasonNamesUnavailableLookup(buildRejectionReasons(results)), "%v", buildRejectionReasons(results))
	})

	t.Run("incapable source, every step seeded", func(t *testing.T) {
		wrap := func(m *source.MemorySource) source.Sourcer {
			return source.NewMultiSource(source.NewMemorySource(), searchOnly{m})
		}
		pass, results, err := chainVerify(t, f, chainPolicy(f, false), wrap, []source.CollectionEnvelope{build, push}, chImage, chRootB1)
		require.NoError(t, err)
		assert.True(t, pass)
		assert.False(t, reasonNamesUnavailableLookup(buildRejectionReasons(results)), "%v", buildRejectionReasons(results))
	})

	t.Run("incapable source, step nobody consumes from", func(t *testing.T) {
		pol := chainPolicy(f, false)
		pushStep := pol.Steps["push"]
		pushStep.ArtifactsFrom = nil
		pol.Steps["push"] = pushStep
		wrap := func(m *source.MemorySource) source.Sourcer { return searchOnly{m} }
		_, results, err := chainVerify(t, f, pol, wrap, []source.CollectionEnvelope{push}, chImage)
		require.NoError(t, err)
		assert.False(t, reasonNamesUnavailableLookup(buildRejectionReasons(results)), "%v", buildRejectionReasons(results))
	})
}
