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

//go:build darwin

package commandrun

import (
	"crypto"
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

// Output parity, stated as a contract a cross-platform policy can rely on.
//
// The Linux tracer fills the top-level comms/cmdlines/digests tables and
// per-process openedFiles from ProcessInfo.Comm/Cmdline/ProgramDigest/
// ExeDigest/OpenedFiles. This backend leaves every one of those EMPTY on
// purpose: the sandbox report channel gives the parent/pre-exec comm (a wrong
// name), no argv, no proof execve ran (so no image digest that reads as "these
// bytes ran"), and a read digest that cannot enter the consumed-byte
// openedFiles map. The measurements it DOES have (the exec'd image path, each
// exec's and each read's collector-open digest) therefore reach the v0.2 wire
// on the per-process program path and on processes[].syscalls, where the claim
// is explicit, and the coverage gaps declare why the generic tables are empty.
//
// This test pins that split through the REAL production marshaler (MarshalJSON
// emits v0.2), so a future change cannot silently start populating a generic
// table with a claim this channel cannot support, nor drop the per-event
// evidence that gives a syscall-reading policy parity.
func TestDarwinV02CarriesEvidenceOnSyscallsNotGenericTables(t *testing.T) {
	t.Parallel()
	const rootPid, child = 100, 101
	execDigest := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "1111111111111111111111111111111111111111111111111111111111111111"}
	readDigest := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "2222222222222222222222222222222222222222222222222222222222222222"}
	in := darwinTreeInput{
		rootPid: rootPid,
		events: []sandboxEvent{
			{pid: rootPid, op: opExecStar, detail: "/bin/sh", pin: 1},
			{pid: child, op: opExecStar, detail: "/usr/bin/clang", pin: 2},
			{pid: child, op: opFileRead, detail: "/workspace/input.h",
				fileSnapshot: &FileSnapshot{Status: "digest-at-collector-open", Digest: readDigest}},
		},
		members: map[int]bool{rootPid: true, child: true},
		facts: map[int]procFacts{
			rootPid: {ppid: 1, pgid: rootPid, ok: true},
			child:   {ppid: rootPid, pgid: rootPid, ok: true},
		},
		digests: map[pinID]cryptoutil.DigestSet{1: execDigest, 2: execDigest},
	}
	procs := buildDarwinTree(in, &DarwinTraceDiagnostics{})

	rc := New()
	rc.Processes = procs
	wire, err := json.Marshal(rc) // the production v0.2 path
	require.NoError(t, err)

	var v02 V02Predicate
	require.NoError(t, json.Unmarshal(wire, &v02))

	// The exec'd image paths ARE interned into the top-level paths table.
	require.Contains(t, v02.Paths, "/bin/sh")
	require.Contains(t, v02.Paths, "/usr/bin/clang")

	// The generic tables the Linux tracer fills are EMPTY here, by design.
	require.Empty(t, v02.Comms, "report comm is the parent/pre-exec name; withheld rather than signed as the process's own")
	require.Empty(t, v02.Cmdlines, "argv is not observable on the sandbox report channel")
	require.Empty(t, v02.Digests, "no ProgramDigest/ExeDigest/openedFiles digest can be signed as the bytes that ran")
	for _, p := range v02.Processes {
		require.Empty(t, p.OpenedFiles, "a collector-open read digest must not enter the consumed-byte openedFiles map")
		require.Equal(t, -1, p.CommID)
		require.Equal(t, -1, p.CmdlineID)
		require.Equal(t, -1, p.ProgramDigestID)
		require.Equal(t, -1, p.ExeDigestID)
	}

	// The evidence a cross-platform policy reads instead: each exec's and each
	// read's collector-open digest, carried on the per-process syscalls and
	// surviving the round-trip.
	var round CommandRun
	require.NoError(t, json.Unmarshal(wire, &round))
	seenExec, seenRead := map[string]bool{}, map[string]bool{}
	for _, p := range round.Processes {
		for _, ev := range p.SyscallEvents {
			switch ev.Syscall {
			case "execve":
				if len(ev.PathDigestAtCollectorOpen) > 0 {
					seenExec[ev.Path] = true
				}
			case opFileRead:
				if ev.PathDigestAtCollectorOpen[cryptoutil.DigestValue{Hash: crypto.SHA256}] != "" {
					seenRead[ev.Path] = true
				}
			}
		}
	}
	require.True(t, seenExec["/usr/bin/clang"], "exec image digest must survive to the v0.2 wire on the syscall event")
	require.True(t, seenRead["/workspace/input.h"], "read digest must survive to the v0.2 wire on the syscall event")
}
