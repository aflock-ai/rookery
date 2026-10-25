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

// jade:ring local

package nodereceipt

import (
	"bytes"
	"crypto/elliptic"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

func darwinFixture(t *testing.T) LaunchDarwin {
	t.Helper()
	l := fixture(t, &key(t, elliptic.P256()).PublicKey)
	pr := nodeevidence.ProfileSeatbelt{Kind: nodeevidence.ProfileKindLaunchdSeatbelt, Label: nodeevidence.LabelPrefix + "agent1",
		User: "agent1", PlistTemplateSHA256: strings.Repeat("1", 64), SeatbeltSHA256: strings.Repeat("2", 64)}
	var err error
	pr.BoundarySHA256, err = nodeevidence.BoundaryDigestV5(pr)
	require.NoError(t, err)
	return LaunchDarwin{
		ID: l.ID, StartedAt: l.StartedAt,
		Host:    nodeevidence.HostDarwin{OS: "darwin", OSVersion: "27.2", Kernel: "27.2.0", Launchd: "7.0.0"},
		Profile: pr, UID: 502, Argv: l.Argv, Hello: l.Hello, SessionKey: l.SessionKey,
		Job: nodeevidence.LaunchdJob{Label: pr.Label, Runs: 3, PID: 4242, AgentPID: 4243, AgentCDHash: strings.Repeat("c4", 20)},
		Readback: []nodeevidence.Fact{
			{Fact: nodeevidence.FactUID, Value: "502", Status: nodeevidence.StatusObserved, Source: "node:/proc_pidinfo"},
			{Fact: nodeevidence.FactStartSocketMode, Value: "0600", Status: nodeevidence.StatusObserved, Source: "node:/lstat"},
		},
		SameUIDOutsideUnit: "none-at-launch",
		Principal:          testPrincipal,
	}
}

// decodeV5 reads a statement's predicate exactly: an unknown member, as the
// verifier's openDarwin would refuse it, fails the test.
func decodeV5(t *testing.T, b []byte) (intoto.Statement, nodeevidence.LaunchBoundaryV5) {
	t.Helper()
	var st intoto.Statement
	require.NoError(t, json.Unmarshal(b, &st))
	d := json.NewDecoder(bytes.NewReader(st.Predicate))
	d.DisallowUnknownFields()
	var lb nodeevidence.LaunchBoundaryV5
	require.NoError(t, d.Decode(&lb))
	return st, lb
}

func TestStatementV5IsADarwinReceipt(t *testing.T) {
	l := darwinFixture(t)
	node := key(t, elliptic.P256())
	b, err := StatementV5(l, &node.PublicKey)
	require.NoError(t, err)
	st, lb := decodeV5(t, b)
	require.Equal(t, nodeevidence.BoundaryV5PredicateType, st.PredicateType)
	sessionSHA, _ := nodeevidence.SPKIDigest(l.SessionKey)
	nodeSHA, _ := nodeevidence.SPKIDigest(&node.PublicKey)
	subj := map[string]string{}
	for _, s := range st.Subject {
		subj[s.Name] = s.Digest["sha256"]
	}
	require.Equal(t, map[string]string{nodeevidence.SubjectSessionKey: sessionSHA, nodeevidence.SubjectNodeKey: nodeSHA}, subj)

	require.Equal(t, l.Profile, lb.Profile)
	require.Equal(t, l.Host, lb.Host)
	require.Equal(t, nodeevidence.SessionDarwin{KeySHA256: sessionSHA, KeyCustody: nodeevidence.KeyCustodyNodeMemory,
		Principal: testPrincipal, Job: l.Job}, lb.Session)
	require.Equal(t, l.StartedAt.UTC().Truncate(time.Second), lb.Launch.StartedAt)
	require.Nil(t, lb.Launch.EndedAt)
	require.True(t, lb.Launch.UIDExclusive)
	require.Equal(t, l.Readback, lb.Readback)
	require.Equal(t, nodeevidence.CoverageV5{LaterImages: "not-covered", SameUIDOutsideUnit: "none-at-launch", Descendants: nodeevidence.DescendantsES}, lb.Coverage)
	require.Equal(t, nodeevidence.EgressModeNone, lb.Egress.Mode)
	// No sandbox reading is unavailable, never denied (until the node reads it).
	require.Equal(t, nodeevidence.Sandbox{Status: nodeevidence.StatusUnavailable, Source: "node:sandbox_check",
		NetworkIP: "unknown", DeniedPaths: []nodeevidence.SandboxDenied{}}, lb.Sandbox)
}

func TestStatementV5CarriesAnObservedSandboxOnTheAgentPID(t *testing.T) {
	l := darwinFixture(t)
	l.Sandbox = &nodeevidence.Sandbox{Status: nodeevidence.StatusObserved, Source: "node:sandbox_check", PID: l.Job.AgentPID, NetworkIP: "denied",
		DeniedPaths: []nodeevidence.SandboxDenied{{Path: "/var/run/docker.sock", Status: "denied"}}}
	b, err := StatementV5(l, &key(t, elliptic.P256()).PublicKey)
	require.NoError(t, err)
	_, lb := decodeV5(t, b)
	require.Equal(t, *l.Sandbox, lb.Sandbox)
}

func TestStatementV5RefusesWhatItCannotStandBehind(t *testing.T) {
	node := &key(t, elliptic.P256()).PublicKey
	for name, mut := range map[string]func(*LaunchDarwin){
		"stale boundary digest":       func(l *LaunchDarwin) { l.Profile.BoundarySHA256 = strings.Repeat("7", 64) },
		"not a launchd-seatbelt box":  func(l *LaunchDarwin) { l.Profile.Kind = "systemd-unit" },
		"linux host":                  func(l *LaunchDarwin) { l.Host.OS = "linux" },
		"no launchd version":          func(l *LaunchDarwin) { l.Host.Launchd = "" },
		"job of another box":          func(l *LaunchDarwin) { l.Job.Label = nodeevidence.LabelPrefix + "agent2" },
		"job with no pid":             func(l *LaunchDarwin) { l.Job.PID = 0 },
		"job never started":           func(l *LaunchDarwin) { l.Job.Runs = 0 },
		"job with no agent pid":       func(l *LaunchDarwin) { l.Job.AgentPID = 0 },
		"agent pid is the job's":      func(l *LaunchDarwin) { l.Job.AgentPID = l.Job.PID },
		"an unsigned agent":           func(l *LaunchDarwin) { l.Job.AgentCDHash = "" },
		"an agent cdhash not hex":     func(l *LaunchDarwin) { l.Job.AgentCDHash = strings.Repeat("C4", 20) },
		"a sha256 for a cdhash":       func(l *LaunchDarwin) { l.Job.AgentCDHash = strings.Repeat("c4", 32) },
		"uppercase launch id":         func(l *LaunchDarwin) { l.ID = strings.ToUpper(l.ID) },
		"no start time":               func(l *LaunchDarwin) { l.StartedAt = time.Time{} },
		"root agent":                  func(l *LaunchDarwin) { l.UID = 0 },
		"no argv":                     func(l *LaunchDarwin) { l.Argv = nil },
		"session key on P-384":        func(l *LaunchDarwin) { l.SessionKey = &key(t, elliptic.P384()).PublicKey },
		"short hello digest":          func(l *LaunchDarwin) { l.Hello.AgentExeSHA256 = "abc" },
		"no principal":                func(l *LaunchDarwin) { l.Principal = "" },
		"unknown coverage":            func(l *LaunchDarwin) { l.SameUIDOutsideUnit = "maybe" },
		"malformed fact":              func(l *LaunchDarwin) { l.Readback[0].Source = "/lstat" },
		"sandbox read on another pid": func(l *LaunchDarwin) { l.Sandbox = observedOn(l.Job.AgentPID + 1) },
		"sandbox read on the job pid": func(l *LaunchDarwin) { l.Sandbox = observedOn(l.Job.PID) },
		"unread sandbox names a pid": func(l *LaunchDarwin) {
			l.Sandbox = &nodeevidence.Sandbox{Status: nodeevidence.StatusUnavailable, Source: "node:sandbox_check", PID: 7,
				NetworkIP: "unknown", DeniedPaths: []nodeevidence.SandboxDenied{}}
		},
		"unread sandbox says denied": func(l *LaunchDarwin) {
			l.Sandbox = &nodeevidence.Sandbox{Status: nodeevidence.StatusUnavailable, Source: "node:sandbox_check",
				NetworkIP: "denied", DeniedPaths: []nodeevidence.SandboxDenied{}}
		},
		"sandbox status outside the enum": func(l *LaunchDarwin) { s := observedOn(l.Job.AgentPID); s.Status = "configured"; l.Sandbox = s },
		"denied path status outside the enum": func(l *LaunchDarwin) {
			s := observedOn(l.Job.AgentPID)
			s.DeniedPaths[0].Status = "inaccessible"
			l.Sandbox = s
		},
	} {
		l := darwinFixture(t)
		mut(&l)
		_, err := StatementV5(l, node)
		require.Error(t, err, name)
	}
	_, err := StatementV5(darwinFixture(t), &key(t, elliptic.P384()).PublicKey)
	require.Error(t, err, "node key on P-384")
}

func observedOn(pid int) *nodeevidence.Sandbox {
	return &nodeevidence.Sandbox{Status: nodeevidence.StatusObserved, Source: "node:sandbox_check", PID: pid, NetworkIP: "denied",
		DeniedPaths: []nodeevidence.SandboxDenied{{Path: "/var/run/docker.sock", Status: "denied"}}}
}
