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
	"testing"
	"time"

	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The Adobe v4 shape (F34): the push step's Rego reads the build step's signed
// record through attestationsFrom, so with only the image digest the push
// cannot pass its own gate until the build is reached, and the build is only
// reached through the push's materials.
var f34NeedsBuild = []byte(`package f34

has_build {
	count(input.steps.build.collections) > 0
}

deny[msg] {
	not has_build
	msg := "push rule needs the build record"
}
`)

func f34Policy(f *invFixture) Policy {
	return Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, PublicKeys: f.publicKeys(), Steps: map[string]Step{
		"build": {Name: "build", Attestations: []Attestation{{Type: chainType}}, Functionaries: []Functionary{f.functionary()}},
		"push": {
			Name: "push", Functionaries: []Functionary{f.functionary()},
			ArtifactsFrom: []string{"build"}, AttestationsFrom: []string{"build"},
			Attestations: []Attestation{{Type: chainType, RegoPolicies: []RegoPolicy{{Name: "needs-build.rego", Module: f34NeedsBuild}}}},
		},
	}}
}

func TestChainReach_ConsumerWhoseRegoNeedsItsProducer(t *testing.T) {
	f := newInvFixture(t)
	build := chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR})
	push := chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil)

	pass, results, err := chainVerify(t, f, f34Policy(f), nil, []source.CollectionEnvelope{build, push}, chImage)
	require.NoError(t, err)
	assert.True(t, pass, "results: %+v", results)
	assert.Equal(t, []string{"build-1"}, chainPassedRefs(results["build"]))
	assert.Equal(t, []string{"push-1"}, chainPassedRefs(results["push"]))
}

func TestChainReach_TentativeConsumerStillHasToPass(t *testing.T) {
	other := newInvFixture(t)
	for name, corpus := range map[string]func(f *invFixture) []source.CollectionEnvelope{
		// An unauthorized push never seeds, tentative or not.
		"push signed by an untrusted key": func(f *invFixture) []source.CollectionEnvelope {
			return []source.CollectionEnvelope{
				chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
				chainColl(t, other, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
			}
		},
		// The tentative seed reaches a build whose bytes are not the push's:
		// the build is reached and passes its own gate, but nothing consumes
		// it, so the orphan rule removes it and the verify fails.
		"build reached tentatively but not the producer": func(f *invFixture) []source.CollectionEnvelope {
			return []source.CollectionEnvelope{
				chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR, "lib.jar": chJar}),
				chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR, "lib.jar": chJarBad}, nil),
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInvFixture(t)
			pass, results, err := chainVerify(t, f, f34Policy(f), nil, corpus(f), chImage)
			require.NoError(t, err)
			assert.False(t, pass)
			assert.Empty(t, results["push"].Passed)
			for _, pc := range results["build"].Passed {
				t.Errorf("build %s must not survive without a consumer", pc.Collection.Reference)
			}
		})
	}
}

// A tentative seed is only a hint; a build it reached that no surviving
// consumer accepts is reported as an orphan.
func TestChainReach_TentativeReachOrphansAreReported(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR, "lib.jar": chJar}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR, "lib.jar": chJarBad}, nil),
	}
	_, results, err := chainVerify(t, f, f34Policy(f), nil, corpus, chImage)
	require.NoError(t, err)
	var orphan ErrChainOrphan
	found := false
	for _, rc := range results["build"].Rejected {
		if errors.As(rc.Reason, &orphan) && rc.Collection.Reference == "build-1" {
			found = true
		}
	}
	assert.True(t, found, "build-1 is rejected as an orphan: %+v", results["build"].Rejected)
}
