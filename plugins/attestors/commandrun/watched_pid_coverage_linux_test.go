// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package commandrun

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// chainDepth is deeper than emit_filter's six-level ancestor walk, so a level
// is only found if the level above it was keyed in watched_pids.
const chainDepth = 10

// #15879 removed the hash worker's AddWatchedPID, which wrote each process's
// pid into watched_pids after its first open had been hashed. Every process
// in this chain of shells opens files (the loader, libc, the pids file)
// before forking the next, so on main each was also added back that way. The
// whole chain must still be traced. With every fork hook switched off the
// chain is carried only by the keys written when a process is first seen,
// which is the case the late userspace add could have mattered for.
func TestDeepBuildTreeIsTracedWithoutTheUserspaceWatchedAdd(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	for _, leg := range []struct{ name, skip string }{
		{"fork-hooks", ""},
		{"fork-hooks-off", "fentry_wake_up_new_task,kprobe_wake_up_new_task,raw_tp_sched_process_fork,tp_btf_sched_switch"},
	} {
		t.Run(leg.name, func(t *testing.T) {
			if leg.skip != "" {
				t.Setenv("CILOCK_DEV_BPF_SKIP_PROGRAMS", leg.skip)
			}
			ws := t.TempDir()
			leaf := filepath.Join(ws, "leaf.in")
			if err := os.WriteFile(leaf, []byte("leaf\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			// The trailing ':' keeps each shell from exec'ing the next one in
			// place, so every level is its own process.
			t.Setenv("PIDFIX_CHAIN", `echo $$ >> pids; if [ "$1" -gt 0 ]; then /bin/sh -c "$PIDFIX_CHAIN" chain $(($1 - 1)); :; else exec /bin/cat leaf.in; fi`)
			actx, err := attestation.NewContext("watched-pid-coverage", []attestation.Attestor{},
				attestation.WithContext(context.Background()),
				attestation.WithWorkingDir(ws),
				attestation.WithHashes(defaultHashes()),
				attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableDefaults: true, DisableSystemQuery: true}),
			)
			if err != nil {
				t.Fatal(err)
			}
			rc := New(WithCommand([]string{"/bin/sh", "-c", `/bin/sh -c "$PIDFIX_CHAIN" chain ` + strconv.Itoa(chainDepth-1)}),
				WithTracing(true), WithSilent(true))
			if err := rc.Attest(actx); err != nil {
				t.Fatalf("attest: %v", err)
			}
			b, err := os.ReadFile(filepath.Join(ws, "pids"))
			if err != nil {
				t.Fatal(err)
			}
			want := strings.Fields(string(b))
			if len(want) != chainDepth {
				t.Fatalf("the chain wrote %d pids, want %d: %q", len(want), chainDepth, want)
			}
			// The pids file holds $$, the pid in the shell's own pid
			// namespace, while rc.Processes holds kernel-global pids, so in a
			// nested pid namespace the two never match (Codex r7, #15886).
			// Each level is found instead by its argv ("chain N"), and the
			// chain by its parent links, which compare global to global.
			// Level "chain 0" execs cat, which replaces its argv, so it is
			// the process that read the leaf.
			levels := map[int]ProcessInfo{}
			leafRead := false
			for _, p := range rc.Processes {
				for n := 1; n < chainDepth; n++ {
					// The level runs the expanded script; the outer shell's
					// argv also ends "chain 9" but holds "$PIDFIX_CHAIN".
					if strings.HasSuffix(p.Cmdline, " chain "+strconv.Itoa(n)) && strings.Contains(p.Cmdline, "echo $$ >> pids") {
						levels[n] = p
					}
				}
				if _, ok := p.OpenedFiles[leaf]; ok {
					leafRead = true
					levels[0] = p
				}
			}
			for n := chainDepth - 1; n >= 0; n-- {
				p, ok := levels[n]
				if !ok {
					t.Errorf("level %d (chain %d) of the build was not traced", chainDepth-1-n, n)
					continue
				}
				if up, ok := levels[n+1]; ok && p.ParentPID != up.ProcessID {
					t.Errorf("chain %d (pid %d) has parent %d, not chain %d (pid %d)", n, p.ProcessID, p.ParentPID, n+1, up.ProcessID)
				}
			}
			if !leafRead {
				t.Errorf("the leaf's open of %s, %d levels down, was not recorded", leaf, chainDepth)
			}
		})
	}
}
