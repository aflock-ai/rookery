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

package runnersock

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	ne "github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/canonicaljson"
	"github.com/stretchr/testify/require"
)

const helloFull = "gitlab/runner_hello/full"

// configDigest is G6's digest: the canonical form of the config member exactly as the runner sent it.
func configDigest(t *testing.T, line string) string {
	t.Helper()
	var m struct {
		Config json.RawMessage `json:"config"`
	}
	require.NoError(t, json.Unmarshal([]byte(line), &m))
	d, err := canonicaljson.Digest(m.Config)
	require.NoError(t, err)
	return d
}

func testGrant(digest string) ne.NodeBuilderGrantStatement {
	return ne.NodeBuilderGrantStatement{Predicate: ne.NodeBuilderGrant{
		GrantID: "5e6f7a8b-9c0d-4e1f-a2b3-c4d5e6f7a8b9", CIKind: "gitlab", RunnerIDs: []string{"12"},
		RunnerConfigSHA256: digest, RefAllowlist: []string{"refs/heads/main", "refs/tags/v*"},
	}}
}

// granted is a harness whose node holds g (and no test hook deciding jobs for it).
func granted(t *testing.T, g ne.NodeBuilderGrantStatement) *harness {
	t.Helper()
	h := newHarness(t)
	h.s.Hardened = nil
	h.s.Grant = func() (ne.NodeBuilderGrantStatement, bool, string) { return g, true, "" }
	return h
}

func TestHello_ConfigDigestIsTheCanonicalFormAsSent(t *testing.T) {
	h := newHarness(t)
	line := h.v[helloFull]
	r := h.send(helloFull, "", "").(ne.RunnerHelloResult)
	require.Equal(t, configDigest(t, line), r.ConfigSHA256)

	var m ne.RunnerHello
	require.NoError(t, json.Unmarshal([]byte(line), &m))
	typed, err := json.Marshal(m.Config)
	require.NoError(t, err)
	sum := sha256.Sum256(typed)
	require.NotEqual(t, hex.EncodeToString(sum[:]), r.ConfigSHA256, "the digest is not Go's re-encoding of the typed config")

	spaced := h.send(helloFull, "", "", `"session_server":false`, `"session_server" :  false`).(ne.RunnerHelloResult)
	require.Equal(t, r.ConfigSHA256, spaced.ConfigSHA256, "whitespace does not move the digest")
}

func TestHello_HardenedOnlyUnderAGrantThatCoversIt(t *testing.T) {
	h := newHarness(t)
	digest := configDigest(t, h.v[helloFull])

	r := granted(t, testGrant(digest)).send(helloFull, "", "").(ne.RunnerHelloResult)
	require.True(t, r.Hardened, r.Reason)
	require.Empty(t, r.Reason)

	other := testGrant(digest)
	other.Predicate.RunnerIDs = []string{"13"}
	github := testGrant(digest)
	github.Predicate.CIKind = "github"
	for name, c := range map[string]struct {
		g    ne.NodeBuilderGrantStatement
		want string
	}{
		"another configuration": {testGrant(strings.Repeat("0", 64)), "runner-grant: the configuration digest is not the grant's runner_config_sha256"},
		"a runner not granted":  {other, "runner-grant: runner 12 is not in the grant"},
		"a github grant":        {github, "runner-grant: the grant is for ci_kind github"},
	} {
		r := granted(t, c.g).send(helloFull, "", "").(ne.RunnerHelloResult)
		require.False(t, r.Hardened, name)
		require.Equal(t, c.want, r.Reason, name)
	}

	none := newHarness(t)
	none.s.Grant = func() (ne.NodeBuilderGrantStatement, bool, string) {
		return ne.NodeBuilderGrantStatement{}, false, "the builder grant could not be read"
	}
	r = none.send(helloFull, "", "").(ne.RunnerHelloResult)
	require.False(t, r.Hardened)
	require.Equal(t, "the builder grant could not be read", r.Reason, "the holder's reason")

	// A rule the configuration breaks is never outvoted by the grant.
	r = granted(t, testGrant(digest)).send(helloFull, "", "", `"session_server":false`, `"session_server":true`).(ne.RunnerHelloResult)
	require.False(t, r.Hardened)
	require.Contains(t, r.Reason, "runner-config: session_server is configured")
}

// G6 at job_begin. Until GitLab confirms the job (S7, P6) no job is hardened, so every answer names that; the grant's
// own rules are named before it.
func TestMatchJob_TheGrantsRules(t *testing.T) {
	digest := configDigest(t, newHarness(t).v[helloFull])
	const jobVector = "gitlab/job_begin/artifactory"

	h := granted(t, testGrant(digest))
	r := h.send(jobVector, "", "").(ne.JobBeginResult)
	require.False(t, r.Hardened)
	require.Equal(t, "runner-grant: no runner_hello was hardened under this grant; "+reasonJobUnverified, r.Reason)

	require.True(t, h.send(helloFull, "", "").(ne.RunnerHelloResult).Hardened)
	r = h.send(jobVector, "", "", `"id":"123"`, `"id":"124"`).(ne.JobBeginResult)
	require.Equal(t, reasonJobUnverified, r.Reason, "every grant rule holds; only GitLab's confirmation is missing")

	for name, c := range map[string]struct{ from, to, want string }{
		"a runner not granted":  {`"runner_id":"12"`, `"runner_id":"14"`, "runner-grant: runner 14 is not in the grant"},
		"a branch not allowed":  {`"ref":"main"`, `"ref":"dev"`, "runner-ref: refs/heads/dev is not on the grant's ref allowlist"},
		"a tag as a branch ref": {`"ref":"main"`, `"ref":"v1"`, "runner-ref: refs/heads/v1 is not on the grant's ref allowlist"},
		// GitLab sends the short name; a branch named like a full ref stays a branch.
		"a branch named refs/tags/v1":    {`"ref":"main"`, `"ref":"refs/tags/v1"`, "runner-ref: refs/heads/refs/tags/v1 is not on the grant's ref allowlist"},
		"a branch named refs/heads/main": {`"ref":"main"`, `"ref":"refs/heads/main"`, "runner-ref: refs/heads/refs/heads/main is not on the grant's ref allowlist"},
		"a ref of no known type":         {`"ref_type":"branch"`, `"ref_type":"merge_request"`, "runner-ref: ref main names neither a branch nor a tag"},
		"a tag flag on a branch":         {`"tag":false`, `"tag":true`, "runner-ref: ref main names neither a branch nor a tag"},
	} {
		r = h.send(jobVector, "", "", `"id":"123"`, `"id":"`+name+`"`, c.from, c.to).(ne.JobBeginResult)
		require.False(t, r.Hardened, name)
		require.Equal(t, c.want+"; "+reasonJobUnverified, r.Reason, name)
	}
	r = h.send(jobVector, "", "", `"id":"123"`, `"id":"tag"`, `"ref":"main"`, `"ref":"v1.2"`,
		`"ref_type":"branch"`, `"ref_type":"tag"`, `"tag":false`, `"tag":true`).(ne.JobBeginResult)
	require.Equal(t, reasonJobUnverified, r.Reason, "refs/tags/v1.2 matches refs/tags/v*")

	// The grant moved after the hello (another configuration digest): the hello no longer counts.
	h.s.Grant = func() (ne.NodeBuilderGrantStatement, bool, string) {
		return testGrant(strings.Repeat("1", 64)), true, ""
	}
	r = h.send(jobVector, "", "", `"id":"123"`, `"id":"moved"`).(ne.JobBeginResult)
	require.Equal(t, "runner-grant: no runner_hello was hardened under this grant; "+reasonJobUnverified, r.Reason)

	// The grant moved after the hello and dropped a runner the hello served, under the same digest: a fresh hello
	// would fail, so the cached one no longer counts either.
	two := testGrant(digest)
	two.Predicate.RunnerIDs = []string{"12", "14"}
	h2 := granted(t, two)
	require.True(t, h2.send(helloFull, "", "").(ne.RunnerHelloResult).Hardened)
	dropped := testGrant(digest)
	dropped.Predicate.RunnerIDs = []string{"14"}
	h2.s.Grant = func() (ne.NodeBuilderGrantStatement, bool, string) { return dropped, true, "" }
	r = h2.send(jobVector, "", "", `"runner_id":"12"`, `"runner_id":"14"`).(ne.JobBeginResult)
	require.Equal(t, "runner-grant: no runner_hello was hardened under this grant; "+reasonJobUnverified, r.Reason)

	// A runner the grant covers but the hardened hello did not serve: the hello vouched only for its own runners.
	h3 := granted(t, two)
	require.True(t, h3.send(helloFull, "", "").(ne.RunnerHelloResult).Hardened)
	r = h3.send(jobVector, "", "", `"runner_id":"12"`, `"runner_id":"14"`).(ne.JobBeginResult)
	require.Equal(t, "runner-grant: runner 14 was not in the hardened runner_hello; "+reasonJobUnverified, r.Reason)

	// The grant went away (revoked, or unreadable): its reason, nothing else from the grant.
	h.s.Grant = func() (ne.NodeBuilderGrantStatement, bool, string) {
		return ne.NodeBuilderGrantStatement{}, false, reasonNoGrant
	}
	r = h.send(jobVector, "", "", `"id":"123"`, `"id":"gone"`).(ne.JobBeginResult)
	require.Equal(t, reasonNoGrant, r.Reason)
}
