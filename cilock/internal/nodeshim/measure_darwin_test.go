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

package nodeshim

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

var machOBytes = []byte{0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1}

// trustAll stands in for TrustedExecutable where a test needs the chain
// admitted: a test cannot make root-owned directories. launchdbox's own
// tests hold TrustedExecutable to its rules.
func trustAll(t *testing.T) {
	t.Helper()
	old := trustedExecutable
	trustedExecutable = func(string, ...int) error { return nil }
	t.Cleanup(func() { trustedExecutable = old })
}

func exeIn(t *testing.T, body []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent")
	require.NoError(t, os.WriteFile(p, body, 0o755))
	return p
}

// The agent uid owns this file and its directory, under a temporary
// directory anyone can write, as it would any path it can change: it could
// swap the file between measure and exec, so the real check refuses before
// anything is hashed.
func TestDarwinMeasureRefusesAnAgentTheAgentUIDCouldSwap(t *testing.T) {
	_, err := measure(exeIn(t, machOBytes), []int{os.Geteuid() + 7})
	require.ErrorContains(t, err, "agent executable")
}

// The hello names one image and no interpreter (the receipt records
// interpreters: []), so anything the kernel would not exec as a Mach-O
// image is refused.
func TestDarwinMeasureRefusesAnythingButMachO(t *testing.T) {
	trustAll(t)
	for name, body := range map[string][]byte{"script": []byte("#!/bin/sh\necho hi\n"), "ELF": []byte("\x7fELF\x02\x01\x01"), "empty": nil} {
		_, err := measure(exeIn(t, body), nil)
		require.ErrorContains(t, err, "not a Mach-O", name)
	}
	for _, magic := range machO {
		_, err := measure(exeIn(t, append(magic, 0)), nil)
		require.NoError(t, err)
	}
}

// The check runs with the node as the only owner besides root, before the
// hash and again on every later look, and a later refusal is the result.
func TestDarwinMeasureChecksTheChainOnEveryLook(t *testing.T) {
	p := exeIn(t, machOBytes)
	owners := []int{os.Geteuid() + 7}
	looks := 0
	old := trustedExecutable
	t.Cleanup(func() { trustedExecutable = old })
	trustedExecutable = func(name string, got ...int) error {
		require.Equal(t, p, name)
		require.Equal(t, owners, got)
		looks++
		return nil
	}
	m, err := measure(p, owners)
	require.NoError(t, err)
	require.Len(t, m.sum, 64)
	before := looks
	require.NoError(t, m.unchanged())
	require.Equal(t, before+1, looks)
	trustedExecutable = func(string, ...int) error { return os.ErrPermission }
	require.ErrorIs(t, m.unchanged(), os.ErrPermission)
}

// A file put in the agent's place after the measure, by rename or by
// rewrite, is caught by unchanged.
func TestDarwinMeasureCatchesASwap(t *testing.T) {
	trustAll(t)
	for name, swap := range map[string]func(p string){
		"rename over": func(p string) {
			other := p + ".new"
			require.NoError(t, os.WriteFile(other, append(machOBytes, 1), 0o755))
			require.NoError(t, os.Rename(other, p))
		},
		"rewrite": func(p string) { require.NoError(t, os.WriteFile(p, append(machOBytes, 2), 0o755)) },
	} {
		p := exeIn(t, machOBytes)
		m, err := measure(p, nil)
		require.NoError(t, err)
		swap(p)
		require.ErrorContains(t, m.unchanged(), "changed after it was measured", name)
	}
}
