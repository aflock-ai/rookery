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

package nodelaunch

import (
	"context"
	"os"
	"strings"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/launchdbox"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/aflock-ai/rookery/cilock/internal/sbcheck"
)

// sandboxReader is sbcheck.Read: the pinned reader's answers for a pid.
type sandboxReader func(ctx context.Context, pid int, checks []string) (sbcheck.Reading, error)

const (
	sandboxSource = "node:sandbox_check"
	answerUnknown = "unknown"
	// darwinDockerSock is read with network-outbound on its path: a file
	// check answers for a symlink's target, and Docker Desktop's is one (M2).
	darwinDockerSock = "/var/run/docker.sock"
)

// readSandbox is B4m's darwin reading on the agent pid (launch-boundary-v5-
// darwin.md decision 3, cilockd-node-everywhere.md M2). sandbox_check
// answers 1 for a denial, a dead pid and a missing path alike, so:
//   - the reading is observed only with a 0 in it for the same pid: the
//     agent's own sign.sock on network-outbound, the one unix path the
//     profile allows, which must exist before and after; otherwise failed;
//   - a required path is denied or allowed only if it exists before and
//     after the reading; it is observed-absent if it is absent and sealed
//     (pathAbsent) both times (rcv 2026-10-25); otherwise unknown, never
//     denied.
//
// That the pid was held across the reading is the ctl handshake's (held):
// the shim is blocked on go with its connection open.
func readSandbox(ctx context.Context, pid int, agent string, read sandboxReader, probe pathProbe) nodeevidence.Sandbox {
	failed := nodeevidence.Sandbox{Status: nodeevidence.StatusFailed, Source: sandboxSource, NetworkIP: answerUnknown,
		DeniedPaths: []nodeevidence.SandboxDenied{}}
	control := nodeunit.DarwinSignSocket(agent)
	paths := append([]string{control}, nodeevidence.RequiredDarwinDeniedPaths...)
	checks := make([]string, 0, 2+len(nodeevidence.RequiredDarwinDeniedPaths))
	checks = append(checks, "network-outbound="+kernelPath(control), "network-outbound")
	for _, p := range nodeevidence.RequiredDarwinDeniedPaths {
		op := "file-read-data"
		if p == darwinDockerSock {
			op = "network-outbound"
		}
		checks = append(checks, op+"="+kernelPath(p))
	}
	before := presence(paths, probe)
	r, err := read(ctx, pid, checks)
	after := presence(paths, probe)
	if err != nil || len(r.Answers) != len(checks) || before[0] != pathPresent || after[0] != pathPresent || answer(r.Answers[0]) != "allowed" {
		return failed
	}
	s := nodeevidence.Sandbox{Status: nodeevidence.StatusObserved, Source: sandboxSource, PID: pid, NetworkIP: answer(r.Answers[1])}
	for i, p := range nodeevidence.RequiredDarwinDeniedPaths {
		st := answerUnknown
		switch b, a := before[i+1], after[i+1]; {
		case b == pathPresent && a == pathPresent:
			st = answer(r.Answers[i+2])
		case b == pathAbsent && a == pathAbsent:
			st = nodeevidence.DeniedObservedAbsent
		}
		s.DeniedPaths = append(s.DeniedPaths, nodeevidence.SandboxDenied{Path: p, Status: st})
	}
	return s
}

// answer is one sandbox_check result as a row: 0 allowed, 1 denied, and
// anything else, or any errno, unknown.
func answer(a sbcheck.Answer) string {
	switch {
	case a.Errno != 0:
		return answerUnknown
	case a.Result == 0:
		return "allowed"
	case a.Result == 1:
		return "denied"
	}
	return answerUnknown
}

// pathState is what the node itself found at a path: present, absent with
// no way for the agent to make it appear, or neither.
type pathState int

const (
	pathUnknown pathState = iota
	pathPresent
	pathAbsent
)

// pathProbe looks at one path, as the profile names it before kernelPath.
type pathProbe func(string) pathState

func presence(paths []string, probe pathProbe) []pathState {
	out := make([]pathState, len(paths))
	for i, p := range paths {
		out[i] = probe(p)
	}
	return out
}

// agentProbe is the node's probe for the agent pid's credential p. A path
// that stats, following links as the check answers for a link's target, is
// present. A missing one is absent only when launchdbox.SealedAbsent holds
// for the agent's uids and groups. The kernel lists at most 16 groups for a
// process, so a full list may be cut short and settles nothing; nor does a
// credential the node could not read, or uids that disagree.
func agentProbe(p proc, err error) pathProbe {
	sealed := err == nil && p.ruid == p.euid && p.euid == p.svuid && len(p.groups) < maxKinfoGroups
	return func(path string) pathState {
		if _, err := os.Stat(path); err == nil {
			return pathPresent
		}
		if sealed && launchdbox.SealedAbsent(kernelPath(path), p.euid, p.groups) == nil {
			return pathAbsent
		}
		return pathUnknown
	}
}

// maxKinfoGroups is NGROUPS, the size of kinfo_proc's e_ucred.cr_groups.
const maxKinfoGroups = 16

// kernelPath is p as the profile names it: /var is a link to /private/var.
func kernelPath(p string) string {
	if strings.HasPrefix(p, "/var/") {
		return "/private" + p
	}
	return p
}
