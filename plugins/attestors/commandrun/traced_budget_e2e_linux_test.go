// jade:ring merge-queue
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
	"os/exec"
	"testing"
	"time"
)

// A traced `true` is the tracer's fixed cost: every traced build step pays it
// whatever it does. No test held it to a number, so a 14 s floor went unnoticed
// (perffz P1, 2026-11-07, cilock main on AL2023 6.18.56: eBPF 14.5-14.9 s, ptrace
// 0.12-0.18 s, untraced 0.07 s; two ~7 s waits for the kernel to detach the
// perf-event kprobe links). The budgets below are pre-registered from those
// measurements (tracebench-climb.md, perffz): ptrace 1 s; eBPF 2 s, the target the
// P1 fix must reach. Until that fix lands an eBPF run over budget is reported as
// the known failure and skipped, not failed, because the cost is kernel-specific
// (about 100 ms where detach is fast, e.g. Ubuntu 7.0). The P1 fix removes
// knownOverBudget and makes the eBPF budget a hard failure on every cell. The
// skip covers only the known cost: a run over knownCeiling (the 14.9 s
// measured, with headroom) fails, so a regression past it is never skipped.
func TestTracedTrivialCommandUnderBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	trueBin, err := exec.LookPath("true")
	if err != nil {
		t.Skipf("no true binary: %v", err)
	}
	for _, c := range []struct {
		mode            string
		budget          time.Duration
		knownOverBudget string
		knownCeiling    time.Duration
	}{
		{"ptrace", time.Second, "", 0},
		{"ebpf", 2 * time.Second, "perffz P1 (#17131): perf-event kprobe link detach costs two ~7 s batches on some kernels", 20 * time.Second},
	} {
		t.Run(c.mode, func(t *testing.T) {
			t.Setenv(EnvVarTraceMode, c.mode)
			if c.mode == "ebpf" {
				skipIfNoEBPFCaps(t)
			}
			// An earlier test's background teardown is its cost, not this
			// run's: drained first, it cannot land inside the measurement. A
			// kernel-matrix pass that ran TestIOChannelMatrix's eBPF subtests
			// just before put 4.7 s of their link detach on a ptrace run that
			// takes 20-60 ms (debian12, 2026-11-08, #17172).
			AwaitTraceTeardown()
			start := time.Now()
			rc := runUnderEBPFRun(t, []string{trueBin})
			AwaitTraceTeardown() // the process waits for it before exit, so a user does too
			took := time.Since(start)
			if rc.ExitCode != 0 {
				t.Fatalf("traced true exited %d", rc.ExitCode)
			}
			t.Logf("%s: traced true took %v (budget %v)", c.mode, took, c.budget)
			if took <= c.budget {
				return
			}
			if c.knownOverBudget != "" && took <= c.knownCeiling {
				t.Skipf("KNOWN OVER BUDGET %v > %v: %s", took, c.budget, c.knownOverBudget)
			}
			t.Fatalf("%s: a traced true took %v, over the %v budget: the tracer's fixed cost regressed", c.mode, took, c.budget)
		})
	}
}
