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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// judge #25106: `policy draft` prints the publish command with the digest of
// the document the person reviewed. If the source or the platform's trust
// roots change before publish, the platform hydrates other bytes, and publish
// must refuse before anyone is asked to approve them.

var reviewedElsewhere = strings.Repeat("ab", 32)

func TestPolicyPublish_ExpectSHA256RefusesOtherBytesBeforeTheHumanApproval(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	stubSessionKeepHome(t, p.URL)

	_, err := runHumanPublish(t, p.URL, &auth.Credential{PlatformURL: p.URL, Token: "fresh-sign-in", TenantID: "tenant-9"},
		"--as-human", "--expect-sha256", reviewedElsewhere)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sha256:"+draftSHA256(agentPublishHydrated))
	assert.Contains(t, err.Error(), "sha256:"+reviewedElsewhere)
	assert.Zero(t, p.deviceHits, "nobody is asked to approve bytes they did not review")
}

func TestPolicyPublish_ExpectSHA256MatchingGoesOnToTheHumanApproval(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	stubSessionKeepHome(t, p.URL)

	// As draft prints it, prefixed and in either case.
	want := "sha256:" + strings.ToUpper(draftSHA256(agentPublishHydrated))
	_, err := runHumanPublish(t, p.URL, &auth.Credential{PlatformURL: p.URL, Token: "fresh-sign-in", TenantID: "tenant-9"},
		"--as-human", "--expect-sha256", want)
	// The fixture answers the device flow 404: it got as far as asking.
	require.Error(t, err)
	assert.Positive(t, p.deviceHits)
}

func TestAgentPolicyPublish_ExpectSHA256RefusesOtherBytesBeforeTheCeremonyOpens(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	enrollPublishAgent(t, p.URL, false)

	_, err := runAgentPublish(t, p.URL, "--expect-sha256", reviewedElsewhere)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--expect-sha256")
	assert.Zero(t, p.opens, "no ceremony opens over bytes nobody reviewed")

	out, err := runAgentPublish(t, p.URL, "--expect-sha256", draftSHA256(agentPublishHydrated))
	require.NoError(t, err, out)
	assert.Equal(t, 1, p.opens)
}

func TestPolicyPublish_ExpectSHA256MustBeASHA256(t *testing.T) {
	isolateAgentConfig(t)
	p := newCeremonyPlatform(t)
	stubSessionKeepHome(t, p.URL)
	// Given empty (a digest variable that came out empty) is refused too;
	// omitting the flag is the unpinned publish every other test runs.
	for _, bad := range []string{"", "sha256:", "abc", strings.Repeat("zz", 32), strings.Repeat("ab", 31), "sha512:" + reviewedElsewhere} {
		_, err := runHumanPublish(t, p.URL, &auth.Credential{PlatformURL: p.URL, Token: "fresh-sign-in", TenantID: "tenant-9"},
			"--as-human", "--expect-sha256", bad)
		require.Error(t, err, bad)
		assert.Contains(t, err.Error(), "is not a hex sha256", bad)
	}
	assert.Empty(t, p.hydrateAuth, "a malformed digest is refused before anything reaches the platform")
	assert.Zero(t, p.deviceHits)
}
