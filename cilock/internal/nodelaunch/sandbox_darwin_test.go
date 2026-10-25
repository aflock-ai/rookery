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

func present(string) bool { return true }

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
		exists func(string) bool
	}{
		"no 0 in the reading":    {read: fakeReading(nil, nil, &asked), exists: present},
		"the reader failed":      {read: fakeReading(map[string]int{signCheck: 0}, errors.New("not the pin"), &asked), exists: present},
		"sign.sock is not there": {read: fakeReading(map[string]int{signCheck: 0}, nil, &asked), exists: func(p string) bool { return !strings.HasSuffix(p, "sign.sock") }},
	} {
		s := readSandbox(context.Background(), 4243, "agent1", tc.read, tc.exists)
		require.Equal(t, nodeevidence.Sandbox{Status: nodeevidence.StatusFailed, Source: "node:sandbox_check", NetworkIP: "unknown",
			DeniedPaths: []nodeevidence.SandboxDenied{}}, s, name)
	}
}

// A 1 is denied only for a path present before and after the reading; an
// absent path is unknown, never denied (M2).
func TestDarwinSandboxRowForAnAbsentPathIsUnknown(t *testing.T) {
	var asked []string
	calls := 0
	exists := func(p string) bool {
		if p == "/var/run/docker.sock" {
			calls++
			return calls == 1 // gone by the second look
		}
		return p != "/Library/Keychains/System.keychain"
	}
	s := readSandbox(context.Background(), 4243, "agent1", fakeReading(map[string]int{signCheck: 0}, nil, &asked), exists)
	require.Equal(t, nodeevidence.StatusObserved, s.Status)
	require.Equal(t, []nodeevidence.SandboxDenied{{Path: "/var/run/docker.sock", Status: "unknown"}, {Path: "/Library/Keychains/System.keychain", Status: "unknown"}}, s.DeniedPaths)
	require.Equal(t, 2, calls, "stat before and after the reading")
}
