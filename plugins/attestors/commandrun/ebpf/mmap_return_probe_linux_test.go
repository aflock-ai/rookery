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

package ebpf

import (
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// mmapConcurrently runs mappers threads, each mapping 4 MiB of anonymous
// memory with MAP_POPULATE 100 times. vm_mmap_pgoff faults every page in
// before the syscall returns (mm/util.c, mm_populate), so each call spends a
// millisecond or more in the kernel and a thread is preempted inside mmap
// more often than anywhere else. With more threads than 2 x CPUs most of them
// sit inside mmap at any moment, each holding one instance of the mmap return
// probe: the state a 7.0 kernel reaches under a build's many short processes,
// where any task can be preempted inside any syscall. A mapping that fails
// fails the test: a host that cannot map never builds the load, and a probe
// that missed nothing under no load proves nothing.
func mmapConcurrently(t *testing.T, mappers int) {
	t.Helper()
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		failed   int
		firstErr error
	)
	for range mappers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread() // one kernel task per mapper
			defer runtime.UnlockOSThread()
			for range 100 {
				b, err := unix.Mmap(-1, 0, 4<<20, unix.PROT_READ|unix.PROT_WRITE,
					unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_POPULATE)
				if err == nil {
					err = unix.Munmap(b)
				}
				if err != nil {
					mu.Lock()
					failed++
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		t.Fatalf("%d of %d mappers could not complete their mappings (first: %v); the probe never saw the intended load", failed, mappers, firstErr)
	}
}

// The mmap return probe ran with the kernel's default room, max(10, 2 x
// CPUs) calls in flight on the whole host (#16508). A caller asleep on the
// mmap lock, or preempted inside mmap (7.0 kernels are always preemptible),
// keeps its instance, so a threaded build on a 2-CPU guest ran out and the
// returns were skipped: "return:__x64_sys_mmap" missed 51 to 192 times per
// trace on the ubuntu2604 cell. The probe's missed count is the kprobe's
// own (kp.nmissed + rp.nmissed), not a run the BPF program skipped because
// another one held bpf_prog_active (that one lands in the program's
// recursion_misses), which the failure prints to tell the two apart.
func TestMmapReturnProbeHasRoomForConcurrentMappers(t *testing.T) {
	if !probeMissedFromLinkInfo() {
		t.Skip("kernel before 6.7: a PMU kretprobe's missed count is not readable")
	}
	hasCaps, capEff := bpfLoadCapabilities()
	if !hasCaps {
		skipOrFailUnprivileged(t, "runner lacks CAP_SYS_ADMIN and CAP_BPF+CAP_PERFMON ("+capEff+")")
	}
	c, err := Open()
	if err != nil && strings.HasPrefix(err.Error(), "remove memlock:") {
		skipOrFailUnprivileged(t, "cannot raise the memlock limit here: "+err.Error())
	}
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	defer c.Close()

	mmapLink := mmapReturnLink(c)
	if mmapLink == nil {
		t.Skip("no mmap return probe attached on this kernel")
	}
	before, _ := twinLinkMissed(mmapLink, true)
	mappers := 4*runtime.NumCPU() + 32
	mmapConcurrently(t, mappers)
	after, ok := twinLinkMissed(mmapLink, true)
	if !ok {
		t.Fatal("the mmap return probe's missed count is not readable on 6.7+")
	}
	if after != before {
		t.Fatalf("the mmap return probe missed %d returns under %d concurrent mappers on %d CPUs (program recursion_misses %d); it needs room for every caller inside mmap",
			after-before, mappers, runtime.NumCPU(), programMisses(t, mmapLink))
	}
}

// mmapReturnLink is the consumer's mmap return probe link, by any route: a
// kretprobe through the PMU or tracefs, or the kprobe session that replaces
// it where the kernel has one (kretprobeTwins).
func mmapReturnLink(c *Consumer) link.Link {
	for _, p := range c.counted {
		if p.link != nil && strings.HasPrefix(p.label, "return:") && strings.HasSuffix(p.label, "_sys_mmap") {
			return p.link
		}
	}
	for _, l := range append(append([]link.Link{}, c.pmuReturns...), c.tracefsReturns...) {
		if _, fn, ok := linkMissed(l, true); ok && strings.HasSuffix(fn, "_sys_mmap") {
			return l
		}
	}
	return nil
}

// programMisses is the recursion_misses of the program behind l: its runs
// the kernel skipped because a BPF program already held bpf_prog_active on
// that CPU. -1 when it cannot be read.
func programMisses(t *testing.T, l link.Link) int64 {
	t.Helper()
	info, err := l.Info()
	if err != nil {
		return -1
	}
	p, err := ebpf.NewProgramFromID(info.Program)
	if err != nil {
		return -1
	}
	defer p.Close()
	st, err := p.Stats()
	if err != nil {
		return -1
	}
	return int64(st.RecursionMisses)
}
