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
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
)

// notRecorded is the platform knowing nothing of this node in the tenant:
// no node.json names a registration here, so the ceremony runs.
func notRecorded(context.Context, Defaults) (NodeState, error) { return NodeState{}, nil }

// liveNode is an approved, registered node whose principal the platform
// accepts.
func liveNode(context.Context, Defaults) (NodeState, error) {
	return NodeState{Recorded: true, Registration: RegistrationLive, Gitoid: "gitoid:blob:sha256:reg",
		PrincipalLive: true, PrincipalID: "agent-7"}, nil
}

func answering(st NodeState, err error) Verifier {
	return func(context.Context, Defaults) (NodeState, error) { return st, err }
}

// Section 8a's table: every answer but "nothing recorded" and "both live"
// refuses before any approval is asked for, so a rerun never opens a
// request that could not commit, and a read that failed never reads as
// "not approved". Nothing is enrolled and the node is not started.
func TestRunHostRefusesARerunItCannotVerifyAsLive(t *testing.T) {
	recorded := func(reg, id, why string) NodeState {
		return NodeState{Recorded: true, Gitoid: "gitoid:blob:sha256:reg", Registration: reg, PrincipalID: id, PrincipalWhy: why}
	}
	unreachable := errors.New("the registration self-read: platform unreachable")
	for _, tc := range []struct {
		name   string
		verify Verifier
		nilVer bool
		want   []string
	}{
		{name: "no verifier", nilVer: true, want: []string{"could not verify this node's approval", "nothing was opened"}},
		{name: "read failed", verify: answering(NodeState{}, unreachable), want: []string{"could not verify this node's approval, so nothing was opened", "platform unreachable"}},
		{name: "read failed after recording", verify: answering(recorded(RegistrationLive, "", ""), errors.New("exchanging: 502")), want: []string{"could not verify", "502"}},
		{name: "revoked", verify: answering(recorded("revoked", "", ""), nil), want: []string{"registration gitoid:blob:sha256:reg in tenant acme", "is revoked, so nothing was opened"}},
		{name: "expired", verify: answering(recorded("expired", "", ""), nil), want: []string{"is expired"}},
		{name: "pending", verify: answering(recorded("pending", "", ""), nil), want: []string{"is pending"}},
		{name: "differs", verify: answering(recorded("differs", "", ""), nil), want: []string{"is differs"}},
		{name: "unanswered", verify: answering(recorded("", "", ""), nil), want: []string{"is unanswered, so nothing was opened"}},
		{name: "principal absent", verify: answering(recorded(RegistrationLive, "", "no principal in the node's store"), nil),
			want: []string{"is live, but its agent principal is not (no principal in the node's store)", "Renew the principal by node-key proof, or revoke the approval"}},
		{name: "principal refused", verify: answering(recorded(RegistrationLive, "agent-7", "the platform refused it in a credential exchange"), nil),
			want: []string{"(agent principal agent-7: the platform refused it in a credential exchange)", "A new approval cannot commit"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHost(t)
			a := &fakeApprover{verify: tc.verify}
			var out strings.Builder
			var err error
			if tc.nilVer {
				t.Setenv("CILOCK_STATE_DIR", testhome.OwnedDir(t))
				err = RunHost(Env{Ctx: context.Background(), Host: f.Host, Out: &out, Approve: a.wait, Activate: a.activate,
					ReadEK: func() (EK, error) { return EK{PublicDER: ekDER}, nil }}, defaults())
			} else {
				var s string
				s, err = runWith(t, f, defaults(), a)
				out.WriteString(s)
			}
			require.Error(t, err)
			for _, w := range tc.want {
				require.ErrorContains(t, err, w)
			}
			require.Zero(t, a.calls, "an approval was asked for")
			require.Zero(t, f.enrolls, "the node was enrolled")
			require.NotContains(t, out.String(), "Code ")
			require.NotContains(t, out.String(), "6/6")
		})
	}
}

// Nothing recorded in this tenant is a fresh node, or one resuming its open
// request: the ceremony runs as before.
func TestRunHostRunsTheCeremonyWhenNothingIsRecorded(t *testing.T) {
	f := newHost(t)
	a := &fakeApprover{verify: notRecorded}
	_, err := runWith(t, f, defaults(), a)
	require.NoError(t, err)
	require.Equal(t, 1, a.calls)
	require.Equal(t, 1, f.enrolls)
}
