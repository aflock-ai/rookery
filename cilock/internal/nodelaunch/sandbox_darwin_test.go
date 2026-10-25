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
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/sbcheck"
	"github.com/stretchr/testify/require"
)

// fakeReading answers each check with results[op], 1 when unnamed.
func fakeReading(results map[string]int, err error, asked *[]string) sandboxReader {
	return func(_ context.Context, pid int, checks []string) (sbcheck.Reading, error) {
		*asked = checks
		r := sbcheck.Reading{PID: pid}
		for _, c := range checks {
			op, path, _ := strings.Cut(c, "=")
			res, ok := results[c]
			if !ok {
				res = 1
			}
			r.Answers = append(r.Answers, sbcheck.Answer{Operation: op, Path: path, Result: res})
		}
		return r, err
	}
}

func present(string) pathState { return pathPresent }

const signCheck = "network-outbound=/private/var/db/cilockd-box/agent1/sign.sock"

// A reading with the 0 control on the agent's own sign.sock is observed on
// the agent pid: IP from the unfiltered network check, docker.sock from
// network-outbound on its path (a file check answers for a symlink's
// target, M2), the keychain from file-read-data.
func TestDarwinSandboxReadingIsObservedOnlyWithTheControl(t *testing.T) {
	var asked []string
	s := readSandbox(context.Background(), 4243, "agent1", fakeReading(map[string]int{signCheck: 0}, nil, &asked), present)
	require.Equal(t, []string{signCheck, "network-outbound", "network-outbound=/private/var/run/docker.sock",
		"file-read-data=/Library/Keychains/System.keychain"}, asked)
	require.Equal(t, nodeevidence.Sandbox{Status: nodeevidence.StatusObserved, Source: "node:sandbox_check", PID: 4243, NetworkIP: "denied",
		DeniedPaths: []nodeevidence.SandboxDenied{{Path: "/var/run/docker.sock", Status: "denied"}, {Path: "/Library/Keychains/System.keychain", Status: "denied"}}}, s)

	s = readSandbox(context.Background(), 4243, "agent1", fakeReading(map[string]int{signCheck: 0, "network-outbound": 0}, nil, &asked), present)
	require.Equal(t, "allowed", s.NetworkIP, "a 0 is read as allowed, never dropped")
}

// Without the 0 control, with the control path missing, or with no reading,
// a 1 proves nothing (a dead pid answers 1): the sandbox row is failed.
func TestDarwinSandboxReadingFailsWithoutItsControl(t *testing.T) {
	var asked []string
	for name, tc := range map[string]struct {
		read   sandboxReader
		exists pathProbe
	}{
		"no 0 in the reading": {read: fakeReading(nil, nil, &asked), exists: present},
		"the reader failed":   {read: fakeReading(map[string]int{signCheck: 0}, errors.New("not the pin"), &asked), exists: present},
		"sign.sock is not there": {read: fakeReading(map[string]int{signCheck: 0}, nil, &asked), exists: func(p string) pathState {
			if strings.HasSuffix(p, "sign.sock") {
				return pathAbsent // even sealed: the control must be there
			}
			return pathPresent
		}},
	} {
		s := readSandbox(context.Background(), 4243, "agent1", tc.read, tc.exists)
		require.Equal(t, nodeevidence.Sandbox{Status: nodeevidence.StatusFailed, Source: "node:sandbox_check", NetworkIP: "unknown",
			DeniedPaths: []nodeevidence.SandboxDenied{}}, s, name)
	}
}

// A 1 is denied only for a path present before and after the reading. A
// path the node found absent and sealed both times is observed-absent (rcv
// 2026-10-25); one that moved, or that the node could not settle, is
// unknown, never denied (M2).
func TestDarwinSandboxRowForAnAbsentPath(t *testing.T) {
	const docker, keychain = "/var/run/docker.sock", "/Library/Keychains/System.keychain"
	for name, tc := range map[string]struct {
		docker, keychain []pathState // before, after
		want             [2]string
	}{
		"both sealed absent":       {[]pathState{pathAbsent, pathAbsent}, []pathState{pathAbsent, pathAbsent}, [2]string{"observed-absent", "observed-absent"}},
		"present, then gone":       {[]pathState{pathPresent, pathAbsent}, []pathState{pathPresent, pathPresent}, [2]string{"unknown", "denied"}},
		"absent, then present":     {[]pathState{pathAbsent, pathPresent}, []pathState{pathPresent, pathPresent}, [2]string{"unknown", "denied"}},
		"absent but not sealed":    {[]pathState{pathUnknown, pathUnknown}, []pathState{pathPresent, pathPresent}, [2]string{"unknown", "denied"}},
		"sealed once, then unread": {[]pathState{pathAbsent, pathUnknown}, []pathState{pathAbsent, pathAbsent}, [2]string{"unknown", "observed-absent"}},
	} {
		calls := map[string]int{}
		probe := func(p string) pathState {
			seq := map[string][]pathState{docker: tc.docker, keychain: tc.keychain}[p]
			if seq == nil {
				return pathPresent // the control
			}
			calls[p]++
			return seq[calls[p]-1]
		}
		var asked []string
		s := readSandbox(context.Background(), 4243, "agent1", fakeReading(map[string]int{signCheck: 0}, nil, &asked), probe)
		require.Equal(t, nodeevidence.StatusObserved, s.Status, name)
		require.Equal(t, []nodeevidence.SandboxDenied{{Path: docker, Status: tc.want[0]}, {Path: keychain, Status: tc.want[1]}}, s.DeniedPaths, name)
		require.Equal(t, map[string]int{docker: 2, keychain: 2}, calls, "%s: probe before and after the reading", name)
	}
}

// The node's probe: a path that stats is present; a missing one is absent
// only when launchdbox.SealedAbsent holds for the agent's uid and groups;
// anything else, including an agent cred the node could not read, unknown.
func TestDarwinPathProbe(t *testing.T) {
	dir := t.TempDir()
	f := dir + "/f"
	require.NoError(t, os.WriteFile(f, nil, 0o600))
	probe := agentProbe(proc{ruid: 4242, euid: 4242, svuid: 4242, groups: []int{4242}}, nil)
	require.Equal(t, pathPresent, probe(f))
	me := os.Geteuid()
	mine := agentProbe(proc{ruid: me, euid: me, svuid: me, groups: []int{os.Getegid()}}, nil)
	require.Equal(t, pathUnknown, mine(dir+"/missing"), "the agent owns the directory, so it can make the path")
	require.Equal(t, pathAbsent, probe("/var/run/cilock-sealed-absent-test.sock"), "stock /private/var/run is root:daemon 0775 and the agent is not in daemon")
	require.Equal(t, pathUnknown, agentProbe(proc{ruid: 4242, euid: 4242, svuid: 4242, groups: []int{1}}, nil)("/var/run/cilock-sealed-absent-test.sock"), "in group daemon")
	require.Equal(t, pathUnknown, agentProbe(proc{}, errors.New("gone"))("/var/run/cilock-sealed-absent-test.sock"))
	require.Equal(t, pathUnknown, agentProbe(proc{ruid: 4242, euid: 4242, svuid: 4242, groups: make([]int, 16)}, nil)("/var/run/cilock-sealed-absent-test.sock"), "16 groups may be a truncated list")
}
