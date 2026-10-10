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

package commandrun

import "testing"

// When the build's profile asks for no network reports, no process in its tree
// can emit one, so every network report in the machine-wide stream is another
// sandbox's. The unproven-ownership path must not turn those into the root's
// egress. It did on a shared mint worker (#12212): a concurrent session's
// short-lived, already-reaped network canary landed on this build's root as 3
// connects and 4 accepts.
//
// Every attribution path a network report can take is covered here: an
// unreadable pid (unproven), a recycled canary pid, a readable stranger, and
// even a pid the tree claims as a member. None of them can be the build's.
func TestUnreportedProfileAdmitsNoNetworkReports(t *testing.T) {
	t.Parallel()
	const (
		rootPid    = 100
		memberPid  = 101
		unprovenIn = 998
		unprovenTo = 999
		stranger   = 500
		oldCanary  = 700
		ownCanary  = 701
	)
	in := darwinTreeInput{
		rootPid: rootPid,
		events: []sandboxEvent{
			{pid: rootPid, op: opExecStar, detail: "/bin/sh"},
			{pid: unprovenTo, op: opNetworkOutbound, detail: "remote:*:443"},
			{pid: unprovenIn, op: opNetworkInbound, detail: "local:*:45123"},
			{pid: stranger, op: opNetworkOutbound, detail: "remote:*:80"},
			{pid: oldCanary, op: opNetworkOutbound, detail: "remote:*:45123"},
			{pid: memberPid, op: opNetworkOutbound, detail: "remote:*:22"},
			// Our own probe's traffic: skipped, and not counted as a stranger's.
			{pid: ownCanary, op: opNetworkOutbound, detail: "remote:*:45124", canary: true},
		},
		members:  map[int]bool{rootPid: true, memberPid: true},
		canaries: map[int]bool{oldCanary: true, ownCanary: true},
		facts: map[int]procFacts{
			rootPid:   {ppid: 1, pgid: rootPid, ok: true},
			memberPid: {ppid: rootPid, pgid: rootPid, ok: true},
			stranger:  {ppid: 1, pgid: stranger, ok: true},
			// unprovenIn, unprovenTo, oldCanary: facts never read.
		},
		networkUnreported: true,
	}
	diag := &DarwinTraceDiagnostics{}
	procs := buildDarwinTree(in, diag)

	for _, p := range procs {
		if p.Network != nil && len(p.Network.Connections) > 0 {
			t.Errorf("pid %d carries %d connections under a profile with no network rule: %+v",
				p.ProcessID, len(p.Network.Connections), p.Network.Connections)
		}
	}
	if diag.NetworkReportsUnprovenOwnership != 0 {
		t.Errorf("NetworkReportsUnprovenOwnership = %d, want 0: no network report can be this build's here",
			diag.NetworkReportsUnprovenOwnership)
	}
	if diag.NetworkReports != 0 {
		t.Errorf("NetworkReports = %d, want 0", diag.NetworkReports)
	}
	if diag.NetworkReportsUnattributed != 5 {
		t.Errorf("NetworkReportsUnattributed = %d, want 5 (every non-canary network report, counted, not hidden)",
			diag.NetworkReportsUnattributed)
	}
	// The exec evidence is untouched: only network attribution changed.
	if diag.ExecReports != 1 {
		t.Errorf("ExecReports = %d, want 1", diag.ExecReports)
	}
}
