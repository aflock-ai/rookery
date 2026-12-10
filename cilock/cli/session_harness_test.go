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

package cli

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/aflock-ai/rookery/cilock/agentevent"
	alpsevidence "github.com/aflock-ai/rookery/plugins/attestors/alps-evidence"
)

// procTree is a fake process table: pid -> (parent, executable).
type procTree map[int]struct {
	ppid int
	exe  string
}

func (t procTree) read(pid int) (alpsevidence.ProcessInfo, error) {
	p, ok := t[pid]
	if !ok {
		return alpsevidence.ProcessInfo{}, fmt.Errorf("pid %d: %w", pid, alpsevidence.ErrProcessNotFound)
	}
	return alpsevidence.ProcessInfo{PID: pid, PPID: p.ppid, Executable: p.exe}, nil
}

// withProcessTree makes harnessFromEnv read tree for the rest of the test.
func withProcessTree(t *testing.T, tree procTree) {
	t.Helper()
	prev := readProcess
	readProcess = tree.read
	t.Cleanup(func() { readProcess = prev })
}

func TestNearestHarnessIsTheInnermostHarnessAncestor(t *testing.T) {
	type node = struct {
		ppid int
		exe  string
	}
	for _, c := range []struct {
		name string
		tree procTree
		want string
		err  bool
	}{
		// cilock(10) <- sh(9) <- codex(8) <- zsh(7) <- claude(6) <- login(1)
		{"codex inside claude", procTree{
			10: node{9, "/opt/cilock"}, 9: node{8, "/bin/sh"}, 8: node{7, "/usr/local/bin/codex"},
			7: node{6, "/bin/zsh"}, 6: node{1, "/usr/local/bin/claude"}, 1: node{0, "/sbin/launchd"},
		}, agentevent.AdapterCodex, false},
		{"claude inside codex", procTree{
			10: node{9, "/opt/cilock"}, 9: node{8, "/bin/sh"}, 8: node{7, "/usr/local/bin/claude"},
			7: node{6, "/bin/zsh"}, 6: node{1, "/usr/local/bin/codex"}, 1: node{0, "/sbin/init"},
		}, agentevent.AdapterClaudeCode, false},
		{"a single harness", procTree{
			10: node{9, "/opt/cilock"}, 9: node{6, "/bin/bash"}, 6: node{1, "/usr/local/bin/claude"}, 1: node{0, "/sbin/init"},
		}, agentevent.AdapterClaudeCode, false},
		{"opencode nearest", procTree{
			10: node{9, "/opt/cilock"}, 9: node{8, "/usr/local/bin/opencode"}, 8: node{1, "/usr/local/bin/claude"}, 1: node{0, "/sbin/init"},
		}, "opencode", false},
		{"no harness ancestor", procTree{
			10: node{9, "/opt/cilock"}, 9: node{1, "/bin/bash"}, 1: node{0, "/sbin/init"},
		}, "", false},
		{"harness is pid 1", procTree{
			10: node{1, "/opt/cilock"}, 1: node{0, "/usr/local/bin/codex"},
		}, agentevent.AdapterCodex, false},
		// The chain is cut before any harness: what lies above is unknown.
		{"unreadable ancestor", procTree{
			10: node{9, "/opt/cilock"}, 9: node{8, "/bin/sh"},
		}, "", true},
		{"parent loop", procTree{
			10: node{9, "/opt/cilock"}, 9: node{10, "/bin/sh"},
		}, "", false},
	} {
		got, err := nearestHarness(c.tree.read, 10)
		if got != c.want || (err != nil) != c.err {
			t.Errorf("%s: %q %v, want %q (error %v)", c.name, got, err, c.want, c.err)
		}
	}
}

// Two harness ids set: the nearest harness ancestor's own id names the
// session, in either nesting order; no harness ancestor refuses.
func TestNestedHarnessSessionFollowsTheProcessTree(t *testing.T) {
	env := func(k string) string {
		return map[string]string{"CLAUDE_CODE_SESSION_ID": "claude-s", "CODEX_THREAD_ID": "codex-s"}[k]
	}
	codexInClaude := procTree{
		10: {9, "/opt/cilock"}, 9: {8, "/usr/local/bin/codex"}, 8: {1, "/usr/local/bin/claude"}, 1: {0, "/sbin/init"},
	}
	claudeInCodex := procTree{
		10: {9, "/opt/cilock"}, 9: {8, "/usr/local/bin/claude"}, 8: {1, "/usr/local/bin/codex"}, 1: {0, "/sbin/init"},
	}
	plain := procTree{10: {9, "/opt/cilock"}, 9: {1, "/bin/sh"}, 1: {0, "/sbin/init"}}
	for _, c := range []struct {
		name             string
		tree             procTree
		adapter, harness string
		fails            bool
	}{
		{"claude->codex", codexInClaude, agentevent.AdapterCodex, "codex-s", false},
		{"codex->claude", claudeInCodex, agentevent.AdapterClaudeCode, "claude-s", false},
		{"no harness ancestor", plain, "", "", true},
	} {
		a, h, err := agentevent.HarnessFromEnv(env, func() (string, error) { return nearestHarness(c.tree.read, 10) })
		if a != c.adapter || h != c.harness || (err != nil) != c.fails {
			t.Errorf("%s: %q %q %v", c.name, a, h, err)
		}
	}
}

// The walk runs on this platform's real process table: reading this test's
// own ancestry succeeds (it may or may not run under a harness).
func TestNearestHarnessReadsTheRealProcessTree(t *testing.T) {
	_, err := nearestHarness(alpsevidence.NewOSProcessSource().ReadProcess, os.Getpid())
	if errors.Is(err, alpsevidence.ErrUnsupportedPlatform) {
		t.Skip("process inspection is not implemented on this platform")
	}
	if err != nil {
		t.Fatalf("walking this process's ancestry: %v", err)
	}
}
