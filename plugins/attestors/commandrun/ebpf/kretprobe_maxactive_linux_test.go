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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The openat return probe runs out of instances under a parallel build with
// fanotify: every open waits in the kernel for the permission answer, and the
// default of 2 x CPUs in flight was exhausted. Each return past it was
// skipped, and the openat events of whole process starts never reached the
// ring (tracebench c-make, 2026-10-25: 218-670 openat returns missed per run,
// 1-4 source files missing as materials). The return probes are attached with
// room for kretprobeMaxActive calls in flight.
func TestOpenatReturnProbeHasRoomForAParallelBuild(t *testing.T) {
	hasCaps, capEff := bpfLoadCapabilities()
	if !hasCaps {
		skipOrFailUnprivileged(t, "runner lacks CAP_SYS_ADMIN and CAP_BPF+CAP_PERFMON ("+capEff+")")
	}
	// The probe under test is the kretprobe's; another tracer's r4096 line
	// on a shared host must not stand in for it.
	t.Setenv(openCaptureEnv, "3")
	events := ""
	for _, p := range []string{"/sys/kernel/tracing/kprobe_events", "/sys/kernel/debug/tracing/kprobe_events"} {
		if _, err := os.Stat(p); err == nil {
			events = p
			break
		}
	}
	if events == "" {
		t.Skip("no tracefs kprobe_events: the return probes attach with the kernel default")
	}
	c, err := Open()
	if err != nil && strings.HasPrefix(err.Error(), "remove memlock:") {
		// A container that may not raise RLIMIT_MEMLOCK cannot run the
		// tracer at all; that is the runner, not the object.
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
	b, err := os.ReadFile(events)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("r%d:", kretprobeMaxActive)
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.HasPrefix(f[0], want) && strings.HasSuffix(f[len(f)-1], "_sys_openat") {
			return
		}
	}
	t.Fatalf("no openat return probe with maxactive %d in %s:\n%s", kretprobeMaxActive, events, b)
}

// openConcurrently runs 64000 opens from 32 goroutines. With maxactive 1 the
// one in-flight instance is taken at entry whatever the program's filter
// decides, so these opens take it from each other and returns are skipped.
func openConcurrently(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	for g := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := filepath.Join(dir, fmt.Sprint(g))
			for range 2000 {
				f, err := os.Create(p)
				if err == nil {
					err = f.Close()
				}
				if err != nil {
					mu.Lock()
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
		t.Fatalf("the concurrent opens did not complete, so the probe never saw the intended load: %v", firstErr)
	}
}

func openWithTinyMaxActive(t *testing.T) *Consumer {
	t.Helper()
	hasCaps, capEff := bpfLoadCapabilities()
	if !hasCaps {
		skipOrFailUnprivileged(t, "runner lacks CAP_SYS_ADMIN and CAP_BPF+CAP_PERFMON ("+capEff+")")
	}
	prev := kretprobeMaxActive
	kretprobeMaxActive = 1
	t.Cleanup(func() { kretprobeMaxActive = prev })
	// These tests are about the kretprobe pool; the default rank has none.
	t.Setenv(openCaptureEnv, "3")
	c, err := Open()
	if err != nil && strings.HasPrefix(err.Error(), "remove memlock:") {
		// A container that may not raise RLIMIT_MEMLOCK cannot run the
		// tracer at all; that is the runner, not the object.
		skipOrFailUnprivileged(t, "cannot raise the memlock limit here: "+err.Error())
	}
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// A return probe with no room left skips the return, and the only record of
// it is the probe's missed count. ProbesMissed must report it, so the trace
// can count the loss instead of signing a receipt that looks complete.
func TestProbesMissedReportsReturnsPastMaxActive(t *testing.T) {
	if !probeMissedFromLinkInfo() {
		t.Skip("kernel before 6.7: TestProbesMissedBefore67ReadsKprobeProfile covers it")
	}
	c := openWithTinyMaxActive(t)
	if m := c.ProbesMissed(); m.ReturnsUnmeasured != 0 || m.EntriesUnmeasured != 0 {
		t.Fatalf("ProbesMissed = %+v before any open; every probe should be measured on 6.7+", m)
	}
	openConcurrently(t)
	if m := c.ProbesMissed(); m.Missed == 0 || m.ReturnsUnmeasured != 0 || m.EntriesUnmeasured != 0 {
		t.Fatalf("ProbesMissed = %+v after 64000 concurrent opens with maxactive 1; want the skipped returns counted", m)
	}
}

// Before 6.7 no link reports its missed count. Every return probe without an
// fexit twin (here the forced rank 3's openat pair) then goes through tracefs,
// and its count is read from kprobe_profile; only the entry
// probes are unmeasured. (Run on any kernel: the pre-6.7 path is forced.)
func TestProbesMissedBefore67ReadsKprobeProfile(t *testing.T) {
	if _, _, err := readTracefsMissed("none"); err != nil {
		t.Skipf("tracefs unavailable: %v", err)
	}
	// Before 6.7 a kernel runs the trampoline hooks (no preempt=lazy), and a
	// twin's kprobe link could not report its count either.
	t.Setenv(tracingPreemptEnv, "0")
	prev := probeMissedFromLinkInfo
	probeMissedFromLinkInfo = func() bool { return false }
	t.Cleanup(func() { probeMissedFromLinkInfo = prev })
	c := openWithTinyMaxActive(t)
	if len(c.pmuReturns) != 0 || len(c.tracefsReturns) == 0 {
		t.Fatalf("%d return probes through the PMU, %d through tracefs; before 6.7 every one must be readable from tracefs",
			len(c.pmuReturns), len(c.tracefsReturns))
	}
	openConcurrently(t)
	m := c.ProbesMissed()
	// The kernel's own model, never the forced one, decides whether kprobe
	// skips go uncounted (#16813). On a kernel that preempts kernel code
	// (ubuntu2604's preempt=lazy) kprobe_profile misses those, so its counts
	// stay in Missed and every tracefs return is also unmeasured.
	if want := c.KernelPreemption().Preemptible; m.KprobeSkipsUncounted != want {
		t.Fatalf("KprobeSkipsUncounted = %v on a kernel read as %+v, want %v", m.KprobeSkipsUncounted, c.KernelPreemption(), want)
	}
	wantUnmeasured := uint64(0)
	if m.KprobeSkipsUncounted {
		wantUnmeasured = uint64(len(c.tracefsReturns))
	}
	if m.Missed == 0 || m.ReturnsUnmeasured != wantUnmeasured {
		t.Fatalf("ProbesMissed = %+v; want the skipped openat returns counted from kprobe_profile and %d returns unmeasured", m, wantUnmeasured)
	}
	if m.EntriesUnmeasured != uint64(len(c.entryProbes)) || m.EntriesUnmeasured == 0 {
		t.Fatalf("EntriesUnmeasured = %d, want every entry probe (%d): nothing reports their count before 6.7", m.EntriesUnmeasured, len(c.entryProbes))
	}
}

func TestTracefsMissedPairsEventsWithTheirProfileLines(t *testing.T) {
	events := "r4096:cilock_7_1_a1/_x64_sys_openat __x64_sys_openat\n" +
		"r4096:other_9/_x64_sys_openat __x64_sys_openat\n" +
		"r4096:cilock_7_1_b2/_x64_sys_connect __x64_sys_connect\n" +
		"r4096:cilock_7_11_c3/_x64_sys_openat2 __x64_sys_openat2\n"
	profile := "  _x64_sys_openat   100   5\n  _x64_sys_openat   900   70\n  _x64_sys_connect   3   1\n  _x64_sys_openat2  4  9\n"
	missed, found, err := tracefsMissed(events, profile, "cilock_7_1")
	if err != nil || missed != 6 || found != 2 {
		t.Fatalf("tracefsMissed = %d missed, %d found, %v; want 6 from this consumer's two probes only", missed, found, err)
	}
	for name, ev := range map[string][2]string{
		"one profile line short": {events, "  _x64_sys_openat 1 0\n"},
		"lines out of step":      {events, "  _x64_sys_connect 1 0\n  _x64_sys_openat 1 0\n  _x64_sys_openat 1 0\n  _x64_sys_openat2 1 0\n"},
		"no group":               {"r:_x64_sys_openat __x64_sys_openat\n", "  _x64_sys_openat 1 0\n"},
	} {
		if _, _, err := tracefsMissed(ev[0], ev[1], "cilock_7_1"); err == nil {
			t.Errorf("%s: tracefsMissed returned no error; a list it cannot pair is not a count", name)
		}
	}
}

func TestWaitingReturnsMatchEveryArchitecture(t *testing.T) {
	for _, sym := range []string{"__x64_sys_openat", "__arm64_sys_openat", "__x64_sys_openat2", "__x64_sys_connect", "__x64_sys_mmap", "__arm64_sys_mmap"} {
		if !waitingReturns[syscallOfSymbol(sym)] {
			t.Errorf("%s does not get the raised maxactive", sym)
		}
	}
	for _, sym := range []string{"__x64_sys_unlinkat", "__x64_sys_clone", "__x64_sys_vfork"} {
		if waitingReturns[syscallOfSymbol(sym)] {
			t.Errorf("%s gets the raised maxactive; it returns without waiting", sym)
		}
	}
}

// Before 6.7 the kernel either has no link info for a perf-event probe or
// answers with a missed field it never fills; both are "not measured".
func TestKernelReportsProbeMissedFrom67(t *testing.T) {
	cases := []struct {
		code uint32
		err  error
		want bool
	}{
		{4<<16 | 18<<8, nil, false},
		{5<<16 | 15<<8, nil, false},
		{6<<16 | 6<<8 | 30, nil, false},
		{6<<16 | 7<<8, nil, true},
		{7 << 16, nil, true},
		{7 << 16, errors.New("uname failed"), false},
	}
	for _, c := range cases {
		if got := kernelReportsProbeMissed(c.code, c.err); got != c.want {
			t.Errorf("kernelReportsProbeMissed(%#x, %v) = %v, want %v", c.code, c.err, got, c.want)
		}
	}
}
