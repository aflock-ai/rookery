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

package ebpf

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// #25548: on ubuntu2604's 7.0 kernel (preempt=lazy) the vfs_open witness, a
// kprobe session there, skipped 4 runs while the fanotify handler armed the
// write watch, and the watch then vouched for no count: all 40 intermediates
// of TestFanotify_IntermediatesAreDeterministicMaterials lost their digests.
// A bpf() map command raises the CPU's bpf_prog_active with only migration
// disabled, so a task that preempts the arming thread inside it, and every
// task its CPU runs before the command resumes, skips each kprobe program it
// reaches.
//
// A tick lands inside a command's window too seldom to show it in seconds, so
// the workload preempts the arming thread on purpose: a SCHED_FIFO priority 1
// opener on the same CPU wakes every 20 microseconds, preempts it wherever it
// is (an RT wakeup preempts kernel code under preempt=lazy too) and opens a
// file, through the vfs_open witness. Before the fix the watch voided itself
// in every run (about 4,300 skips in 3 s); with it the commands run on a
// SCHED_FIFO priority 2 thread, which the opener cannot preempt,
// and the watch must stay sound.
func TestArmingTheWriteWatchMakesNoWatchHookSkip(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	defer c.Close()
	if !c.watchCapable {
		t.Skipf("the write watch does not run on this kernel (hooks %v, misses unmeasurable %v)", c.watchHooks, c.watchUnmeasurable)
	}
	if !c.kernelPreempt.Preemptible {
		t.Skipf("this kernel never preempts a bpf() map command (%s)", c.kernelPreempt.Reason)
	}
	var cpus unix.CPUSet
	if err := unix.SchedGetaffinity(0, &cpus); err != nil || cpus.Count() < 1 {
		t.Fatalf("affinity: %v", err)
	}
	cpu := -1
	for i := 0; i < 1024 && cpu < 0; i++ {
		if cpus.IsSet(i) {
			cpu = i
		}
	}
	pin := func() {
		runtime.LockOSThread()
		var one unix.CPUSet
		one.Set(cpu)
		if err := unix.SchedSetaffinity(0, &one); err != nil {
			t.Errorf("pin to CPU %d: %v", cpu, err)
		}
	}

	dir := t.TempDir()
	const files = 64
	sts := make([]unix.Stat_t, files)
	for i := range sts {
		p := filepath.Join(dir, fmt.Sprintf("f%02d", i))
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := unix.Stat(p, &sts[i]); err != nil {
			t.Fatal(err)
		}
	}

	var stop atomic.Bool
	var opens, arms atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		pin()
		// Never unlocked: the thread ends with the goroutine, and the RT
		// policy with it.
		attr := unix.SchedAttr{Size: unix.SizeofSchedAttr, Policy: unix.SCHED_FIFO, Priority: 1}
		if err := unix.SchedSetAttr(0, &attr, 0); err != nil {
			t.Errorf("the preempting opener cannot be SCHED_FIFO: %v", err)
			return
		}
		p := filepath.Join(dir, "f00")
		nap := unix.Timespec{Nsec: 20_000}
		for !stop.Load() {
			_ = unix.Nanosleep(&nap, nil)
			fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Errorf("open: %v", err)
				return
			}
			_ = unix.Close(fd)
			opens.Add(1)
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		pin()
		defer runtime.UnlockOSThread()
		for i := 0; !stop.Load(); i++ {
			st := sts[i%files]
			if _, armed, err := c.ArmWriteWatch(uint64(st.Dev), st.Ino); err != nil || !armed { //nolint:unconvert // Stat_t.Dev widths differ by GOARCH
				t.Errorf("arm: armed %v, err %v", armed, err)
				return
			}
			// The handler binds each hashed open too (BindFanotifyOpen).
			if err := c.BindFanotifyOpen(unix.Gettid(), uint64(i%1000+1), uint64(st.Dev), st.Ino); err != nil { //nolint:unconvert,gosec // Stat_t.Dev widths differ by GOARCH; i is small
				t.Errorf("bind: %v", err)
				return
			}
			arms.Add(1)
		}
	}()
	time.Sleep(3 * time.Second)
	stop.Store(true)
	wg.Wait()

	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	t.Logf("CPU %d: %d opens, %d arms; kernel preemption: %s", cpu, opens.Load(), arms.Load(), c.kernelPreempt.Reason)
	if opens.Load() == 0 || arms.Load() == 0 {
		t.Fatalf("vacuous: %d opens, %d arms", opens.Load(), arms.Load())
	}
	if ok, why := c.WriteWatchHealth(); !ok {
		t.Fatalf("arming the watch made a watch hook skip runs, so it vouches for no count: %s", why)
	}
}
