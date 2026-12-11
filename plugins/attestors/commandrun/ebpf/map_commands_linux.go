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

package ebpf

import (
	"runtime"
	"sync"

	"golang.org/x/sys/unix"
)

// A bpf() map command from user space (lookup, update, delete, and each step
// of an iteration) raises its CPU's bpf_prog_active for the whole command
// with only migration disabled (bpf_disable_instrumentation in
// include/linux/bpf.h, called by bpf_map_copy_value, bpf_map_update_value and
// map_delete_elem in kernel/bpf/syscall.c). A kprobe or kprobe-session program
// that fires on that CPU meanwhile is skipped and counted in its
// recursion_misses (trace_call_bpf and kprobe_multi_link_prog_run,
// kernel/trace/bpf_trace.c). On a kernel that preempts kernel code
// (TracingPreemption) a tick can switch away from the command inside that
// window, and every task the CPU runs before the command resumes skips each
// such program it reaches. Those programs are the twins that replace the
// trampoline programs there, and they fire for every task on the host, so a
// skip is a declared miss whoever made it. The fanotify handler makes these
// commands for every event it reads (LineageReader.Of, BindFanotifyOpen,
// ArmWriteWatch) while the build runs, so on ubuntu2604's 7.0 kernel the
// vfs_open witness twin skipped runs and the write watch vouched for no
// count: all 40 intermediates of TestFanotify_IntermediatesAreDeterministicMaterials
// lost their digests (#25548).
//
// So every map command this package makes once the hooks are attached runs
// through mapCmd (or unpreempted, for a reader handed out of the Consumer):
// on one thread of its own at SCHED_FIFO priority 2, which no ordinary task
// and no priority 1 RT task preempts, so the window closes before anything
// else runs on its CPU (TestEveryMapCommandRunsUnpreempted holds the package
// to it). Priority 2, not 1: a priority 1 task pinned to the CPU still gets
// the thread rescheduled mid-command (the equal-priority push in
// check_preempt_equal_prio, kernel/sched/rt.c), which
// TestArmingTheWriteWatchMakesNoWatchHookSkip showed in 3 runs of 10 on 7.0.
// A thread that cannot have SCHED_FIFO (no CAP_SYS_NICE, a cgroup without RT
// runtime) runs them as before, and a skip is still counted where the kernel
// counts it.

// mapCommandThread runs the commands. Started on first use and never ended:
// a parked thread costs nothing, and the policy stays with it.
type mapCommandThread struct {
	once sync.Once
	reqs chan func()
	// fifo is why the thread is not SCHED_FIFO, "" when it is. Set before
	// once.Do returns.
	fifo string
}

var mapCommands mapCommandThread

func (m *mapCommandThread) start() {
	m.reqs = make(chan func())
	ready := make(chan struct{})
	go func() {
		runtime.LockOSThread() // never unlocked: the policy must not reach another goroutine
		m.fifo = "the capability hook did not run"
		privileged(func() {
			attr := unix.SchedAttr{Size: unix.SizeofSchedAttr, Policy: unix.SCHED_FIFO, Priority: 2}
			m.fifo = "" // without SCHED_FIFO the commands run as before
			if err := unix.SchedSetAttr(0, &attr, 0); err != nil {
				m.fifo = "sched_setattr: " + err.Error()
			}
		})
		close(ready)
		for f := range m.reqs {
			f()
		}
	}()
	<-ready
}

// startMapCommands starts the command thread where this kernel can preempt a
// map command. Open calls it, before a file-capability drop leaves no thread
// that may raise CAP_SYS_NICE.
func startMapCommands(preemptible bool) {
	if preemptible {
		mapCommands.once.Do(mapCommands.start)
	}
}

// mapCommandsUnpreempted says whether map commands run unpreempted here, and
// if not, why.
func mapCommandsUnpreempted(preemptible bool) string {
	if !preemptible {
		return "map commands: the kernel does not preempt them"
	}
	mapCommands.once.Do(mapCommands.start)
	if mapCommands.fifo != "" {
		return "map commands not unpreempted: " + mapCommands.fifo
	}
	return "map commands unpreempted (SCHED_FIFO)"
}

// mapCmd runs f, which makes bpf() map commands, unpreempted where this
// kernel can preempt one.
func (c *Consumer) mapCmd(f func()) { unpreempted(c.kernelPreempt.Preemptible, f) }

// unpreempted runs f, which makes bpf() map commands and nothing that blocks
// for long, on the command thread when preemptible says this kernel can
// preempt one, and here otherwise. f must not call unpreempted.
func unpreempted(preemptible bool, f func()) {
	if !preemptible {
		f()
		return
	}
	mapCommands.once.Do(mapCommands.start)
	done := make(chan struct{})
	mapCommands.reqs <- func() {
		defer close(done)
		f()
	}
	<-done
}
