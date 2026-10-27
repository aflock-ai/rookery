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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/nodeapprove"
	"github.com/stretchr/testify/require"
)

func ekHex() string {
	s := sha256.Sum256(ekDER)
	return hex.EncodeToString(s[:])
}

// fakeApprover stands in for nodeapprove.Client.Wait: it records what setup
// asked with, shows a code through the prompt, and answers err or approves,
// delivering an opened principal unless resumed. Its activate stands in for
// auth.ActivateEnrolledAgent: it promotes the pending principal, or fails
// with activateErr and keeps it pending.
type fakeApprover struct {
	calls       int
	dir         string
	ev          nodeapprove.Evidence
	err         error
	resumed     bool
	expiresAt   string
	noExpiry    bool
	activated   []auth.AgentCredential
	activateErr error
	// verify is setup's Verifier for the run; nil is notRecorded.
	verify Verifier
}

func (a *fakeApprover) activate(platform string, expected auth.AgentCredential) (auth.AgentSigningIdentity, error) {
	a.activated = append(a.activated, expected)
	if a.activateErr != nil {
		return auth.AgentSigningIdentity{}, a.activateErr
	}
	c, err := auth.LookupAgentID(platform, expected.AgentID, true)
	if err != nil || c == nil {
		return auth.AgentSigningIdentity{}, fmt.Errorf("nothing pending: %v", err)
	}
	return auth.AgentSigningIdentity{}, auth.SaveAgent(*c)
}

func (a *fakeApprover) wait(ctx context.Context, dir string, ev nodeapprove.Evidence, prompt func(nodeapprove.Pending)) (*nodeapprove.Approval, error) {
	a.calls++
	a.dir, a.ev = dir, ev
	prompt(nodeapprove.Pending{
		DeviceCode: "dc", UserCode: "WDJB-MJHT", VerificationURI: "https://platform.example.com/auth/node-approve",
		ExpiresAt: time.Now().Add(15 * time.Minute), EKSPKISHA256: ekHex(),
	})
	if a.err != nil {
		return nil, a.err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ap := &nodeapprove.Approval{TokenType: "node-approval", TenantID: ev.TenantID, TenantName: "acme", ApprovalID: "appr-1", EKSPKISHA256: ekHex(), AgentID: "agent-7"}
	if !a.resumed {
		ap.ExpiresAt, ap.Credential = a.expiresAt, "refresh-credential"
		if ap.ExpiresAt == "" && !a.noExpiry {
			ap.ExpiresAt = time.Now().Add(8 * time.Hour).UTC().Format(time.RFC3339)
		}
	}
	return ap, nil
}

// Setup asks for approval with this EK, the tenant it resolved, and what
// the machine says about itself, and keeps the request in root's own
// directory. It shows the code and the page, never a link with the code in it.
func TestRunHostAsksForApprovalWithTheEvidence(t *testing.T) {
	f := newHost(t)
	require.NoError(t, os.MkdirAll(filepath.Join(f.Root, "proc/sys/kernel"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.Root, "proc/sys/kernel/hostname"), []byte("Build_01.Example.COM\n"), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(f.Root, "etc"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.Root, "etc/os-release"), []byte("NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n"), 0o644))
	a := &fakeApprover{}
	out, err := runWith(t, f, defaults(), a)
	require.NoError(t, err)
	require.Equal(t, 1, a.calls)
	require.Equal(t, filepath.Join(f.Root, SetupStateDir), a.dir)
	require.Equal(t, nodeapprove.Evidence{TenantID: acme.ID, EKPublicDER: ekDER, Host: "build01.example.com", OS: "Ubuntu 24.04.1 LTS",
		Agent: nodeapprove.AgentRequest{Name: "node build01.example.com", TTLSeconds: 28800}}, a.ev)
	require.Contains(t, out, "Code        WDJB-MJHT")
	require.NotContains(t, out, "user_code=")
	require.Contains(t, out, "Ctrl-C is safe")
	require.Contains(t, out, "approved in acme ("+acme.ID+") (approval appr-1)")
}

func TestRunHostReportsEveryWayTheWaitEnds(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		cancel bool
		want   string
	}{
		"denied":  {err: fmt.Errorf("%w: not our machine", nodeapprove.ErrDenied), want: "not our machine. Nothing was registered"},
		"expired": {err: nodeapprove.ErrExpired, want: "run cilock node setup again to get a new code"},
		"ctrl-c":  {cancel: true, want: "run cilock node setup again to keep waiting on the same code"},
		"refused": {err: fmt.Errorf("invalid_request: ek is not RSA-2048"), want: "waiting for approval: invalid_request"},
		// No usable node.json, yet the door says this EK is approved (#15242).
		"ek already approved": {err: fmt.Errorf("asking for a code: %w", nodeapprove.ErrEKAlreadyApproved),
			want: "this TPM's EK is already approved for tenant acme (" + acme.ID + "), so no code was issued; revoke that approval, or restore the node's state"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newHost(t)
			ctx, cancel := context.WithCancel(context.Background())
			if tc.cancel {
				cancel()
			}
			defer cancel()
			var out strings.Builder
			a := &fakeApprover{err: tc.err}
			err := RunHost(Env{Ctx: ctx, Host: f.Host, Out: &out, Approve: a.wait, Activate: a.activate, Verify: notRecorded,
				ReadEK: func() (EK, error) { return EK{PublicDER: ekDER}, nil }}, defaults())
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, out.String(), "approved in")
		})
	}
}

func TestHostAndOSClaimsAreBounded(t *testing.T) {
	f := newHost(t)
	require.Equal(t, "unnamed", hostName(f.Host), "no hostname file")
	require.Equal(t, "Linux", osName(f.Host), "no os-release")
	require.NoError(t, os.MkdirAll(filepath.Join(f.Root, "proc/sys/kernel"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.Root, "proc/sys/kernel/hostname"), []byte(strings.Repeat("a", 100)+"\n"), 0o644))
	require.Equal(t, strings.Repeat("a", 64), hostName(f.Host))
	require.NoError(t, os.MkdirAll(filepath.Join(f.Root, "etc"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.Root, "etc/os-release"), []byte("PRETTY_NAME=\""+strings.Repeat("é", 40)+"\"\n"), 0o644))
	name := osName(f.Host)
	require.LessOrEqual(t, len(name), 64)
	require.Equal(t, strings.Repeat("é", 32), name, "cut on a rune boundary")
}

// storeFile is root's agent store setup keeps the node's principal in.
func storeFile(f *fakeHost) string {
	return filepath.Join(f.Root, SetupStateDir, "agent", "agent-credentials.json")
}

func activeAgent(t *testing.T, id string) *auth.AgentCredential {
	t.Helper()
	c, err := auth.LookupAgentID("https://platform.example.com", id, false)
	require.NoError(t, err)
	return c
}

// The principal the approval delivered is stored pending in root's own
// store, never the operator's, and becomes active only through a redemption.
func TestRunHostRedeemsTheDeliveredPrincipalInRootsStore(t *testing.T) {
	f := newHost(t)
	f.fail["runuser"] = true // stop before the hand-off, to read root's store
	a := &fakeApprover{}
	out, err := runWith(t, f, defaults(), a)
	require.ErrorContains(t, err, "registering this node")
	require.Equal(t, []auth.AgentCredential{{TenantID: acme.ID, AgentID: "agent-7"}}, a.activated)
	c := activeAgent(t, "agent-7")
	require.NotNil(t, c)
	require.Equal(t, "refresh-credential", c.RefreshCredential)
	require.Equal(t, acme.ID, c.TenantID)
	fi, err := os.Stat(filepath.Dir(storeFile(f)))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), fi.Mode().Perm())
	require.FileExists(t, storeFile(f))
	require.Contains(t, out, "agent principal agent-7 active")
	require.NotContains(t, out, "refresh-credential")
}

// A rerun after the principal is active, but before the node registered,
// learns the verdict again and goes on without redeeming anything.
func TestRunHostRerunAfterApprovalKeepsTheActivePrincipal(t *testing.T) {
	f := newHost(t)
	f.fail["runuser"] = true
	_, err := runWith(t, f, defaults(), &fakeApprover{})
	require.ErrorContains(t, err, "registering this node")
	delete(f.fail, "runuser")
	again := &fakeApprover{resumed: true}
	out, err := runWith(t, f, defaults(), again)
	require.NoError(t, err)
	require.Empty(t, again.activated)
	require.Contains(t, out, "agent principal agent-7 (until ")
}

// A redemption the platform did not answer leaves the principal pending; the
// rerun, which cannot open a credential, redeems the one already stored.
func TestRunHostRetriesAPendingPrincipalOnRerun(t *testing.T) {
	f := newHost(t)
	_, err := runWith(t, f, defaults(), &fakeApprover{activateErr: errors.New("platform did not answer")})
	require.ErrorContains(t, err, "activating the node's agent principal: platform did not answer")
	require.Nil(t, activeAgent(t, "agent-7"))
	again := &fakeApprover{resumed: true}
	_, err = runWith(t, f, defaults(), again)
	require.NoError(t, err)
	require.Len(t, again.activated, 1)
}

// A resumed run with nothing stored cannot recover the principal: it drops
// the request so the next run opens a new ceremony, as the contract says.
func TestRunHostResumedWithoutAPrincipalStartsOver(t *testing.T) {
	f := newHost(t)
	dir := filepath.Join(f.Root, SetupStateDir)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "approval.json"), []byte("{}"), 0o600))
	a := &fakeApprover{resumed: true}
	_, err := runWith(t, f, defaults(), a)
	require.ErrorContains(t, err, "run cilock node setup again for a new code")
	require.Empty(t, a.activated)
	require.NoFileExists(t, filepath.Join(dir, "approval.json"))
}

// An expired principal is not a principal; an expiry that does not parse is
// not "unbounded", and nothing is stored on it.
func TestRunHostRefusesAnExpiredOrUnreadablePrincipal(t *testing.T) {
	f := newHost(t)
	_, err := runWith(t, f, defaults(), &fakeApprover{expiresAt: "next tuesday"})
	require.ErrorContains(t, err, "unreadable expires_at")
	require.NoFileExists(t, storeFile(f))

	// No expires_at at all is refused the same way: a zero time read as
	// "never expires" would keep the principal forever.
	f = newHost(t)
	_, err = runWith(t, f, defaults(), &fakeApprover{noExpiry: true})
	require.ErrorContains(t, err, "unreadable expires_at: it is absent")
	require.NoFileExists(t, storeFile(f))

	f = newHost(t)
	past := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	f.fail["runuser"] = true // the first run redeems what it was given, then stops
	_, err = runWith(t, f, defaults(), &fakeApprover{expiresAt: past})
	require.ErrorContains(t, err, "registering this node")
	delete(f.fail, "runuser")
	_, err = runWith(t, f, defaults(), &fakeApprover{resumed: true})
	require.ErrorContains(t, err, "run cilock node setup again for a new code")
	require.NoDirExists(t, filepath.Dir(storeFile(f)), "the next ceremony starts with an empty store")
}

// Setup's own state is cilockd's too (#15085): no path it writes names the
// account the node had before R1.
func TestSetupStateDirIsCilockds(t *testing.T) {
	require.Equal(t, "/var/lib/cilockd-setup", SetupStateDir)
}
