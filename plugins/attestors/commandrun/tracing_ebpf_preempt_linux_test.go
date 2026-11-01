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
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// A BPF trampoline program (fentry, fexit) and a program on a non-syscall
// tracepoint run with migration disabled, not preemption: rcu_read_lock_dont_migrate
// in __bpf_prog_enter_recur (kernel/bpf/trampoline.c) and __bpf_trace_run
// (kernel/trace/bpf_trace.c). Each program has one per-CPU recursion count
// (prog->active); a run that finds it already raised is skipped and only
// counted (bpf_prog_inc_misses_counter). So when a task is preempted inside
// the program, every other task that reaches the same hook on that CPU before
// the first one runs again is skipped. Before 7.0 an x86 distro kernel ran
// preempt=voluntary, which never preempts kernel code outside a cond_resched,
// and no program was ever preempted. 7.0 removed none and voluntary on every
// arch with lazy preemption (kernel/Kconfig.preempt), and lazy promotes a
// pending reschedule at the next tick (sched_tick), inside the program or not.
//
// The workload makes that a certainty instead of a load accident: workers
// pinned to one CPU open, read, create, write and unlink files in a tight
// loop, so the scheduler switches between them at tick boundaries that land
// inside the tracer's open and born-ledger programs. Every hook the trace
// depends on must report zero skipped runs, and the open capture must have
// emitted at least every open the workers made.
const (
	preemptWorkerEnv = "COMMANDRUN_TEST_PREEMPT_WORKER"
	preemptDirEnv    = "COMMANDRUN_TEST_PREEMPT_DIR"
	preemptWorkers   = 4
	preemptOpens     = 20000 // reads per worker
	preemptCreates   = 500   // create, write, unlink per worker
)

type preemptWorkerResult struct {
	Opens  int   // successful openat calls, creates included
	Nivcsw int64 // involuntary context switches of the worker's thread
}

func TestEBPFPreemptedProgramsLoseNothing(t *testing.T) {
	if role := os.Getenv(preemptWorkerEnv); role != "" {
		preemptRole(t, role)
		return
	}
	if testing.Short() {
		t.Skip("e2e test: eBPF tracer under a pinned, preempting workload")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root: the eBPF tracer")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	// fanotify's permission answers would pace the loop; the hooks under test
	// are the eBPF path's.
	t.Setenv(EnvVarFanotify, "0")
	skipIfNoEBPFCaps(t)

	// preempt-capture is the kernel-matrix table (kernelmatrix.Tables): one
	// row per pass, so each cell's summary shows what the trampoline capture
	// lost on that kernel and what the default capture lost.
	fmt.Printf("kmx-table: preempt-capture: capture | open rank | opens made | opens emitted | probe misses | ledger hook misses | involuntary switches\n")
	row := func(name string, d TraceDiagnostics, total preemptWorkerResult) {
		var hook uint64
		rank, emitted := "-", uint64(0)
		if d.Capture != nil && d.Capture.Writers != nil {
			for _, n := range d.Capture.Writers.HookMisses {
				hook += n
			}
		}
		if d.Capture != nil && d.Capture.Open != nil {
			rank, emitted = fmt.Sprintf("%d %s", d.Capture.Open.Rank, d.Capture.Open.Mechanism), d.Capture.Open.Emitted
		}
		fmt.Printf("kmx-table: preempt-capture: %s | %s | %d | %d | %d %v | %d | %d\n",
			name, rank, total.Opens, emitted, d.ProbeEventsMissed, d.ProbeEventsMissedBy, hook, total.Nivcsw)
	}

	// The capture as it was before the kernel's preemption model was read:
	// fexit opens and fentry ledger hooks. Measured, not asserted: on a
	// kernel that preempts kernel code these count the runs the kernel
	// skipped, which is what the capture below must not do.
	t.Run("trampoline capture", func(t *testing.T) {
		t.Setenv("CILOCK_TRACING_PREEMPTIBLE", "0")
		d, total := preemptWorkload(t)
		row("trampoline", d, total)
	})

	d, total := preemptWorkload(t)
	row("default", d, total)
	assert.Zero(t, d.ProbeEventsMissed, "probe runs skipped: %v", d.ProbeEventsMissedBy)
	assert.Zero(t, d.ProbesMissedUnmeasured, "probes whose misses could not be read")
	assert.Zero(t, d.RingbufOpenatDrops, "ring buffer dropped opens")
	if assert.NotNil(t, d.Capture, "no capture diagnostics") {
		if assert.NotNil(t, d.Capture.Open, "no open capture diagnostics") && d.Capture.Open.Rank != 3 {
			// Ranks 1 and 2 count what they emitted; rank 3 (kretprobe)
			// does not, and its misses are in ProbeEventsMissed.
			assert.GreaterOrEqual(t, d.Capture.Open.Emitted, uint64(total.Opens),
				"the open capture emitted fewer opens than the workers made (rank %d, %s)", d.Capture.Open.Rank, d.Capture.Open.Mechanism)
		}
		// A ledger that is off or absent reports no misses, so zero misses
		// proves nothing until the ledger is shown healthy: born-ledger mode
		// means every hook attached, recursion_misses is measured, and each
		// hook's count was read and is zero (ebpf.writersMode).
		t.Run("born ledger", func(t *testing.T) {
			if d.Capture.Writers == nil {
				t.Fatal("the eBPF trace carries no diagnostics.capture.writers")
			}
			requireLedgerOn(t, d.Capture.Writers)
		})
	}
}

// preemptWorkload traces the pinned workers once and returns the trace's
// diagnostics and the workers' own counts.
func preemptWorkload(t *testing.T) (TraceDiagnostics, preemptWorkerResult) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o777))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "read.txt"), []byte("x\n"), 0o644))
	self, err := os.Executable()
	require.NoError(t, err)
	t.Setenv(preemptDirEnv, dir)
	t.Setenv(preemptWorkerEnv, "launcher")
	rc := runUnderEBPFRun(t, []string{self, "-test.run=^TestEBPFPreemptedProgramsLoseNothing$", "-test.count=1"})
	require.NotNil(t, rc.Summary, "trace produced no summary")
	d := rc.Summary.Diagnostics
	b, _ := json.Marshal(d)
	t.Logf("diagnostics: %s", b)

	var total preemptWorkerResult
	for i := range preemptWorkers {
		raw, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("worker-%d.json", i)))
		require.NoError(t, err, "worker %d wrote no result", i)
		var r preemptWorkerResult
		require.NoError(t, json.Unmarshal(raw, &r))
		total.Opens += r.Opens
		total.Nivcsw += r.Nivcsw
	}
	t.Logf("workers=%d opens=%d involuntary switches=%d", preemptWorkers, total.Opens, total.Nivcsw)
	// Vacuity: the workers must actually have taken the CPU from each other.
	require.GreaterOrEqual(t, total.Nivcsw, int64(20), "the pinned workers were never preempted; the test proved nothing")
	require.Equal(t, preemptWorkers*(preemptOpens+preemptCreates), total.Opens, "a worker's open failed")
	return d, total
}

// preemptRole is the traced side: the launcher starts the pinned workers and
// waits for them; a worker runs the loop and writes its counts.
func preemptRole(t *testing.T, role string) {
	dir := os.Getenv(preemptDirEnv)
	if role == "launcher" {
		self, err := os.Executable()
		require.NoError(t, err)
		cmds := make([]*exec.Cmd, preemptWorkers)
		for i := range cmds {
			cmds[i] = exec.Command(self, "-test.run=^TestEBPFPreemptedProgramsLoseNothing$", "-test.count=1")
			cmds[i].Env = append(os.Environ(), preemptWorkerEnv+"="+strconv.Itoa(i))
			cmds[i].Stdout, cmds[i].Stderr = os.Stdout, os.Stderr
			require.NoError(t, cmds[i].Start())
		}
		for _, c := range cmds {
			require.NoError(t, c.Wait())
		}
		return
	}
	idx, err := strconv.Atoi(role)
	require.NoError(t, err)
	runtime.LockOSThread()
	var cpus unix.CPUSet
	cpus.Set(0)
	require.NoError(t, unix.SchedSetaffinity(0, &cpus))

	read := filepath.Join(dir, "read.txt")
	buf := make([]byte, 1)
	opens := 0
	every := preemptOpens / preemptCreates
	for i := range preemptOpens {
		fd, err := unix.Openat(unix.AT_FDCWD, read, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		opens++
		_, _ = unix.Read(fd, buf)
		_ = unix.Close(fd)
		if i%every != 0 {
			continue
		}
		// A birth (security_file_open's longest path), a write permission
		// check and a death: the born ledger's hooks.
		name := filepath.Join(dir, fmt.Sprintf("w%d-%d", idx, i))
		fd, err = unix.Openat(unix.AT_FDCWD, name, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC, 0o644)
		require.NoError(t, err)
		opens++
		_, err = unix.Write(fd, buf)
		require.NoError(t, err)
		_ = unix.Close(fd)
		require.NoError(t, unix.Unlink(name))
	}
	var ru unix.Rusage
	require.NoError(t, unix.Getrusage(unix.RUSAGE_THREAD, &ru))
	b, err := json.Marshal(preemptWorkerResult{Opens: opens, Nivcsw: ru.Nivcsw})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("worker-%d.json", idx)), b, 0o644))
}
