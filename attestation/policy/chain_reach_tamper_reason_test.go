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
	"time"

	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The Adobe image-swap drill (#13583): the push step's Rego compares the
// image it pushed with the build record it reads through attestationsFrom,
// and denies with a TAMPER message when they differ. With only the image
// digest, the build is reached through the push's materials, the push's Rego
// sees it and denies TAMPER, the build is then dropped as an orphan (the only
// consumer failed), and the next round judges the push with no build record.
// The verdict is FAIL either way; the reason must still name the tamper.
var swapRego = []byte(`package swap

has_build {
	count(input.steps.build.collections) > 0
}

deny[msg] {
	not has_build
	msg := "no passed build record to compare with"
}

deny[msg] {
	has_build
	msg := "TAMPER: the registry got another image than the build made"
}
`)

func swapPolicy(f *invFixture) Policy {
	pol := f34Policy(f)
	push := pol.Steps["push"]
	push.Attestations = []Attestation{{Type: chainType, RegoPolicies: []RegoPolicy{{Name: "swap.rego", Module: swapRego}}}}
	pol.Steps["push"] = push
	pol.Expires = metav1.Time{Time: time.Now().Add(time.Hour)}
	return pol
}

func TestChainReach_ConsumerRejectionKeepsTheReasonItHadWithItsProducer(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR}, nil),
	}
	pass, results, err := chainVerify(t, f, swapPolicy(f), nil, corpus, chImage)
	require.NoError(t, err)
	assert.False(t, pass, "a tamper never passes")
	assert.Empty(t, results["push"].Passed)
	assert.Empty(t, results["build"].Passed, "the build has no passed consumer")

	var push *RejectedCollection
	for i, rc := range results["push"].Rejected {
		if rc.Collection.Reference == "push-1" {
			push = &results["push"].Rejected[i]
		}
	}
	require.NotNil(t, push, "push-1 is rejected: %+v", results["push"].Rejected)

	msg := push.Reason.Error()
	assert.Contains(t, msg, "TAMPER", "the reason names the tamper the build record showed")
	assert.Contains(t, msg, "no passed build record", "the final round's reason is still reported")
	assert.Less(t, strings.Index(msg, "TAMPER"), strings.Index(msg, "no passed build record"),
		"the reason judged with the producer comes first")

	denies := DenyReasons(push.Reason)
	assert.Contains(t, denies, "TAMPER: the registry got another image than the build made")
	assert.Contains(t, denies, "no passed build record to compare with")

	var withdrawn ErrRejectedBeforeDependenciesWithdrawn
	require.True(t, errors.As(push.Reason, &withdrawn))
	var cvf ErrCollectionValidationFailed
	assert.True(t, errors.As(push.Reason, &cvf), "the final round's error stays reachable")
}

// A collection whose rejection does not change between rounds keeps its reason
// exactly: nothing is added when the earlier context told the same story.
func TestChainReach_UnchangedRejectionIsNotWrapped(t *testing.T) {
	f := newInvFixture(t)
	corpus := []source.CollectionEnvelope{
		chainColl(t, f, "build-1", "build", chRootB1, nil, map[string]string{"app.war": chWAR, "lib.jar": chJar}),
		chainColl(t, f, "push-1", "push", chImage, map[string]string{"app.war": chWAR, "lib.jar": chJarBad}, nil),
	}
	_, results, err := chainVerify(t, f, f34Policy(f), nil, corpus, chImage)
	require.NoError(t, err)
	for _, step := range []string{"build", "push"} {
		for _, rc := range results[step].Rejected {
			var withdrawn ErrRejectedBeforeDependenciesWithdrawn
			if errors.As(rc.Reason, &withdrawn) {
				for _, e := range withdrawn.WithDependencies {
					assert.NotEqual(t, withdrawn.Final.Error(), e.Error(), "%s: a repeated reason is not listed twice", step)
				}
			}
		}
	}
}
