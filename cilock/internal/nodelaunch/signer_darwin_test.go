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

//go:build darwin

// jade:ring local

package nodelaunch

import (
	"context"
	"os"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

// The Mac sign.sock door admits a peer running as the agent uid while the
// box job is on the run and pid the receipt names. It cannot see where the
// peer runs, which the receipt declares (signer_peer_placement).
func TestDarwinSignerPeerIsTheAgentUIDOnTheSameRun(t *testing.T) {
	ok := Launch{User: "agent1", UID: os.Geteuid(), MainPID: 901, InvocationID: box1 + "#4"}
	running := jobPrint(box1, "running", 901, 4, "agent1")
	_, server := unixPair(t)
	code, err := (&SignerDoor{}).checkPeer(context.Background(), newLaunchd(&fakeLaunchctl{prints: []string{running}}), ok, server)
	require.NoError(t, err)
	require.Empty(t, code)

	for name, tc := range map[string]struct {
		launch func(*Launch)
		job    string
		code   string
	}{
		"another uid":           {launch: func(l *Launch) { l.UID++ }, job: running, code: nodeevidence.RefuseSignerPeer},
		"the job ended":         {job: jobPrint(box1, "not running", 0, 4, "agent1"), code: nodeevidence.RefuseSignerLaunchEnded},
		"another run":           {job: jobPrint(box1, "running", 901, 5, "agent1"), code: nodeevidence.RefuseSignerLaunchEnded},
		"another pid":           {job: jobPrint(box1, "running", 902, 4, "agent1"), code: nodeevidence.RefuseSignerLaunchEnded},
		"a job read that fails": {job: "garbage", code: nodeevidence.RefuseSignerLaunchEnded},
	} {
		l := ok
		if tc.launch != nil {
			tc.launch(&l)
		}
		_, server := unixPair(t)
		code, err := (&SignerDoor{}).checkPeer(context.Background(), newLaunchd(&fakeLaunchctl{prints: []string{tc.job}}), l, server)
		require.Error(t, err, name)
		require.Equal(t, tc.code, code, name)
	}

	_, server = unixPair(t)
	require.NoError(t, server.Close())
	code, err = (&SignerDoor{}).checkPeer(context.Background(), newLaunchd(&fakeLaunchctl{prints: []string{running}}), ok, server)
	require.Error(t, err, "no credentials to read")
	require.Equal(t, nodeevidence.RefuseSignerPeer, code)
}
