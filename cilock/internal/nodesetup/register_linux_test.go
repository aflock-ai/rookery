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

//go:build linux

// jade:ring local

package nodesetup

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/nodeapprove"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/stretchr/testify/require"
)

func callsWith(f *fakeHost, prefix string) []string {
	var out []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

var enrollCall = "runuser -u " + nodeunit.NodeUser + " -- env CILOCK_EXPERIMENTAL_NODE=1 " + nodeunit.ShimPath + " node enroll --tenant " +
	acme.ID + " --platform-url https://platform.example.com --state-dir " + NodeStateDir

func handOffCalls(gid string) []string {
	return []string{
		"install -m 0600 -o " + nodeunit.NodeUser + " -g " + gid + " " + SetupStateDir + "/agent/agent-credentials.json " + HandoffDir + "/agent-credentials.json",
		"runuser -u " + nodeunit.NodeUser + " -- install -d -m 0700 " + NodeStateDir + "/agent",
		"runuser -u " + nodeunit.NodeUser + " -- install -m 0600 " + HandoffDir + "/agent-credentials.json " + NodeStateDir + "/agent/.agent-credentials.json.handoff",
		"runuser -u " + nodeunit.NodeUser + " -- mv -f " + NodeStateDir + "/agent/.agent-credentials.json.handoff " + NodeStateDir + "/agent/agent-credentials.json",
	}
}

// #15249: the node account registers the TPM itself, with the existing
// enroll command run through the installed binary, after the approval and
// before the node's unit starts. Root never enrolls.
func TestRunHostRegistersAsTheNodeAccount(t *testing.T) {
	f := newHost(t)
	out, err := runSetup(t, f, defaults())
	require.NoError(t, err)
	require.Equal(t, []string{enrollCall}, callsWith(f, "runuser -u "+nodeunit.NodeUser+" -- env"))
	require.Less(t, slices.Index(f.calls, enrollCall), slices.Index(f.calls, "systemctl restart "+nodeunit.ServeUnitName))
	require.Contains(t, out, "5/6 Register this node (as "+nodeunit.NodeUser+")")
	require.Contains(t, out, "registered as "+nodeunit.NodeUser+" (node-registration gitoid:blob:sha256:reg)")
}

// nodeStore is the node's own credential file under the host root.
func nodeStore(f *fakeHost) string {
	return filepath.Join(f.Root, NodeStateDir, "agent", agentStoreFile)
}

// The principal reaches the node's store written by the node account; root
// only hands it a 0600 copy through its own directory and removes the
// staged copy. Root's store and the request stay, so a rerun resumes.
func TestRunHostHandsThePrincipalToTheNode(t *testing.T) {
	f := newHost(t)
	dir := filepath.Join(f.Root, SetupStateDir)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "approval.json"), []byte("{}"), 0o600))
	_, err := runSetup(t, f, defaults())
	require.NoError(t, err)
	want := handOffCalls(f.users[nodeunit.NodeUser].Gid)
	at := slices.Index(f.calls, want[0])
	require.GreaterOrEqual(t, at, 0, "calls: %v", f.calls)
	require.Equal(t, want, f.calls[at:at+len(want)])
	require.Contains(t, f.calls, "install -d -m 0711 -o root -g 0 "+HandoffDir)
	require.NoDirExists(t, filepath.Join(f.Root, HandoffDir))
	held, err := os.ReadFile(nodeStore(f))
	require.NoError(t, err, "the node's store holds no credential")
	handed, err := os.ReadFile(storeFile(f))
	require.NoError(t, err)
	require.Equal(t, handed, held)
	fi, err := os.Stat(nodeStore(f))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
}

// #15278 review: a rerun after a setup that finished asks for no new
// approval (the platform refuses one for an EK whose approval is live and
// delivers a principal only once), enrolls nothing, and never overwrites the
// principal the node now holds, which it may have renewed.
func TestRunHostRerunAfterSuccessNeedsNoNewApproval(t *testing.T) {
	f := newHost(t)
	_, err := runSetup(t, f, defaults())
	require.NoError(t, err)
	t.Setenv("CILOCK_STATE_DIR", filepath.Dir(nodeStore(f)))
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{PlatformURL: "https://platform.example.com", TenantID: acme.ID,
		AgentID: "agent-7", RefreshCredential: "renewed-by-the-node", ExpiresAt: time.Now().Add(8 * time.Hour)}))
	renewed, err := os.ReadFile(nodeStore(f))
	require.NoError(t, err)

	f.calls = nil
	_, err = runWith(t, f, defaults(), &fakeApprover{resumed: true})
	require.NoError(t, err)
	require.Equal(t, 1, f.enrolls, "the rerun enrolled again")
	require.Empty(t, callsWith(f, "install -m 0600 -o "+nodeunit.NodeUser), "the rerun handed the principal on again")
	got, err := os.ReadFile(nodeStore(f))
	require.NoError(t, err)
	require.Equal(t, renewed, got, "the rerun overwrote the node's principal")

	// A node store that cannot be read is never overwritten.
	require.NoError(t, os.WriteFile(nodeStore(f), []byte("not a store"), 0o600))
	_, err = runWith(t, f, defaults(), &fakeApprover{resumed: true})
	require.ErrorContains(t, err, "reading the node's agent principal")
	got, err = os.ReadFile(nodeStore(f))
	require.NoError(t, err)
	require.Equal(t, "not a store", string(got))
}

// #15278 review: a rerun on a node that is already set up is answered from
// verified state before step 4 (#15242). When that answer is "nothing
// recorded" yet the node's own store holds this approval's principal while
// root's copy has lapsed, or whose own copy has expired, it is refused
// cleanly: no new code, no enroll, nothing dropped and nothing overwritten.
func TestRunHostRerunAfterRootsCopyExpired(t *testing.T) {
	f := newHost(t)
	dir := filepath.Join(f.Root, SetupStateDir)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "approval.json"), []byte("{}"), 0o600))
	_, err := runSetup(t, f, defaults())
	require.NoError(t, err)

	t.Setenv("CILOCK_STATE_DIR", filepath.Dir(storeFile(f)))
	c := activeAgent(t, "agent-7")
	require.NotNil(t, c)
	require.NoError(t, auth.RecordAgentExpiry(*c, time.Now().Add(-time.Minute)))
	t.Setenv("CILOCK_STATE_DIR", filepath.Dir(nodeStore(f)))
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{PlatformURL: "https://platform.example.com", TenantID: acme.ID,
		AgentID: "agent-7", RefreshCredential: "renewed-by-the-node", ExpiresAt: time.Now().Add(8 * time.Hour)}))

	for name, nodeExpiry := range map[string]time.Time{
		"node copy live":    time.Now().Add(8 * time.Hour),
		"node copy expired": time.Now().Add(-time.Minute),
	} {
		t.Setenv("CILOCK_STATE_DIR", filepath.Dir(nodeStore(f))) // setup repoints it at root's store
		require.NoError(t, auth.RecordAgentExpiry(auth.AgentCredential{PlatformURL: "https://platform.example.com",
			TenantID: acme.ID, AgentID: "agent-7", RefreshCredential: "renewed-by-the-node"}, nodeExpiry), name)
		renewed, err := os.ReadFile(nodeStore(f))
		require.NoError(t, err)
		f.calls = nil
		_, err = runWith(t, f, defaults(), &fakeApprover{resumed: true})
		require.ErrorContains(t, err, "this node already holds agent principal agent-7 for tenant "+acme.ID+", but the platform answered for no live registration of it here", name)
		require.Equal(t, 1, f.enrolls, "%s: the rerun enrolled again", name)
		require.Empty(t, callsWith(f, "systemctl restart"), name)
		require.FileExists(t, filepath.Join(f.Root, SetupStateDir, "approval.json"), "%s: the rerun dropped the approval", name)
		got, err := os.ReadFile(nodeStore(f))
		require.NoError(t, err)
		require.Equal(t, renewed, got, "%s: the rerun overwrote the node's principal", name)
	}
}

// #15278 review: the node's store is never written in place. The node
// account copies into a temporary file beside it and renames it over the
// store, so a copy cut short leaves the store absent, never half-written,
// and the rerun hands the principal on again.
func TestHandOffNeverLeavesAHalfWrittenStore(t *testing.T) {
	f := newHost(t)
	calls := handOffCalls("1500")
	rename := calls[len(calls)-1]
	f.failCall[rename] = true
	_, err := runSetup(t, f, defaults())
	require.ErrorContains(t, err, "handing the agent principal to "+nodeunit.NodeUser)
	require.NoFileExists(t, nodeStore(f), "the store was written before the rename")
	require.NoDirExists(t, filepath.Join(f.Root, HandoffDir), "the staged credential outlived the failed hand-off")

	// What a copy cut short leaves behind is overwritten, never read.
	tmp := filepath.Join(filepath.Dir(nodeStore(f)), ".agent-credentials.json.handoff")
	require.NoError(t, os.WriteFile(tmp, []byte(`{"agents":`), 0o600))
	delete(f.failCall, rename)
	_, err = runWith(t, f, defaults(), &fakeApprover{resumed: true})
	require.NoError(t, err)
	held, err := os.ReadFile(nodeStore(f))
	require.NoError(t, err)
	handed, err := os.ReadFile(storeFile(f))
	require.NoError(t, err)
	require.Equal(t, handed, held)
	require.NoFileExists(t, tmp)
}

// agentStoreFile names the file auth writes.
func TestAgentStoreFileIsTheStoresName(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700)) // the store refuses a directory others can read
	t.Setenv("CILOCK_STATE_DIR", dir)
	p, err := auth.AgentStorePath()
	require.NoError(t, err)
	require.Equal(t, agentStoreFile, filepath.Base(p))
}

// The node account must be able to reach the staged copy: a stage under a
// directory others cannot search (SetupStateDir is 0700) is refused, and
// HandoffDir on a stock /var/lib is reachable.
func TestHandOffStagesWhereTheNodeCanReach(t *testing.T) {
	f := newHost(t)
	require.NoError(t, os.MkdirAll(filepath.Join(f.Root, HandoffDir), 0o711))
	require.NoError(t, searchable(f.Host, HandoffDir))
	require.NotEqual(t, SetupStateDir, filepath.Dir(HandoffDir))

	inner := filepath.Join(SetupStateDir, "handoff")
	require.NoError(t, os.MkdirAll(filepath.Join(f.Root, inner), 0o711))
	require.NoError(t, os.Chmod(filepath.Join(f.Root, SetupStateDir), 0o700))
	require.ErrorContains(t, searchable(f.Host, inner), SetupStateDir+" is mode 0700")
}

// A failed enroll keeps the approval request and root's principal, so the
// rerun resumes instead of starting a new ceremony.
func TestRunHostKeepsTheApprovalWhenEnrollFails(t *testing.T) {
	f := newHost(t)
	dir := filepath.Join(f.Root, SetupStateDir)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "approval.json"), []byte("{}"), 0o600))
	f.failCall[enrollCall] = true
	_, err := runSetup(t, f, defaults())
	require.ErrorContains(t, err, "registering this node as "+nodeunit.NodeUser)
	require.FileExists(t, filepath.Join(dir, "approval.json"))
	require.FileExists(t, filepath.Join(dir, "agent", agentStoreFile))
	require.Empty(t, callsWith(f, "systemctl restart "+nodeunit.ServeUnitName), "the node started with no registration")
}

// A hand-off that fails after the enroll succeeded keeps root's principal
// and the request; the rerun hands it off without enrolling again, which the
// platform would refuse as already registered.
func TestRunHostResumesAFailedHandOffWithoutANewEnroll(t *testing.T) {
	f := newHost(t)
	dir := filepath.Join(f.Root, SetupStateDir)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "approval.json"), []byte("{}"), 0o600))
	last := handOffCalls("1500")[2]
	f.failCall[last] = true
	_, err := runSetup(t, f, defaults())
	require.ErrorContains(t, err, "handing the agent principal to "+nodeunit.NodeUser)
	require.FileExists(t, filepath.Join(dir, "approval.json"))
	require.FileExists(t, filepath.Join(dir, "agent", agentStoreFile))

	delete(f.failCall, last)
	f.calls = nil
	_, err = runWith(t, f, defaults(), &fakeApprover{resumed: true})
	require.NoError(t, err)
	require.Equal(t, 1, f.enrolls, "the rerun enrolled again")
	require.Contains(t, f.calls, last)
	require.FileExists(t, nodeStore(f))
}

// A node that registered and holds its principal but did not start keeps
// root's principal and the request, so the rerun starts it without a new
// approval, which the platform refuses for an EK whose approval is live.
func TestRunHostResumesAFailedStartWithoutANewApproval(t *testing.T) {
	f := newHost(t)
	dir := filepath.Join(f.Root, SetupStateDir)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "approval.json"), []byte("{}"), 0o600))
	restart := "systemctl restart " + nodeunit.ServeUnitName
	f.failCall[restart] = true
	_, err := runSetup(t, f, defaults())
	require.ErrorContains(t, err, restart)
	require.FileExists(t, filepath.Join(dir, "approval.json"))
	require.FileExists(t, filepath.Join(dir, "agent", agentStoreFile))

	delete(f.failCall, restart)
	f.calls = nil
	_, err = runWith(t, f, defaults(), &fakeApprover{resumed: true})
	require.NoError(t, err)
	require.Equal(t, 1, f.enrolls, "the rerun enrolled again")
	require.Contains(t, f.calls, restart)
}

// #15105 review: a principal that expires between a failed hand-off and the
// rerun is never handed to the node. The rerun refuses, drops the request
// and root's store, and the next run starts a new ceremony.
func TestRunHostNeverHandsOnAPrincipalThatExpired(t *testing.T) {
	f := newHost(t)
	last := handOffCalls("1500")[2]
	f.failCall[last] = true
	_, err := runSetup(t, f, defaults())
	require.ErrorContains(t, err, "handing the agent principal")
	delete(f.failCall, last)

	t.Setenv("CILOCK_STATE_DIR", filepath.Dir(storeFile(f)))
	c := activeAgent(t, "agent-7")
	require.NotNil(t, c)
	require.NoError(t, auth.RecordAgentExpiry(*c, time.Now().Add(-time.Minute)))

	f.calls = nil
	_, err = runWith(t, f, defaults(), &fakeApprover{resumed: true})
	require.ErrorContains(t, err, "run cilock node setup again for a new code")
	require.NotContains(t, f.calls, last, "an expired principal reached the node")
	require.NoFileExists(t, filepath.Join(f.Root, SetupStateDir, "approval.json"))
	require.NoDirExists(t, filepath.Dir(storeFile(f)))
}

// handable admits only this approval's one principal, unexpired, with a
// stated expiry: every other store is refused before anything is copied.
func TestHandableAdmitsOnlyThisApprovalsLivePrincipal(t *testing.T) {
	now := time.Now()
	ap := &nodeapprove.Approval{TenantID: acme.ID, AgentID: "agent-7"}
	live := auth.AgentCredential{PlatformURL: "https://platform.example.com", TenantID: acme.ID, AgentID: "agent-7",
		RefreshCredential: "r", ExpiresAt: now.Add(time.Hour)}
	for name, tc := range map[string]struct {
		agents []auth.AgentCredential
		want   string
	}{
		"live":         {agents: []auth.AgentCredential{live}},
		"expired":      {agents: []auth.AgentCredential{with(live, func(c *auth.AgentCredential) { c.ExpiresAt = now.Add(-time.Second) })}, want: "expired before it reached the node"},
		"no expiry":    {agents: []auth.AgentCredential{with(live, func(c *auth.AgentCredential) { c.ExpiresAt = time.Time{} })}, want: "expired before it reached the node"},
		"other tenant": {agents: []auth.AgentCredential{with(live, func(c *auth.AgentCredential) { c.TenantID = "11111111-1111-1111-1111-111111111111" })}, want: "not this approval's"},
		"other agent":  {agents: []auth.AgentCredential{with(live, func(c *auth.AgentCredential) { c.AgentID = "agent-8" })}, want: "not this approval's"},
		"none":         {want: "reading the node's agent principal"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "setup", "agent")
			require.NoError(t, os.MkdirAll(dir, 0o700))
			t.Setenv("CILOCK_STATE_DIR", dir)
			for _, c := range tc.agents {
				require.NoError(t, auth.SaveAgent(c))
			}
			err := handable(filepath.Join(dir, agentStoreFile), ap, now)
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func with(c auth.AgentCredential, f func(*auth.AgentCredential)) auth.AgentCredential {
	f(&c)
	return c
}
