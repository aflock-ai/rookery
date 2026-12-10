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
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func coarseNow(t *testing.T) time.Time {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_REALTIME_COARSE, &ts); err != nil {
		t.Fatalf("CLOCK_REALTIME_COARSE: %v", err)
	}
	return time.Unix(ts.Unix())
}

// TestSettleClock_IsTheClockTheKernelStampsCtimeWith pins the source of the
// age SettleForRead measures. What the settle has to establish is that a
// write beginning after the pre-read fstat is stamped with a ctime DIFFERENT
// from the one that fstat saw. The kernel stamps from its coarse realtime
// clock (current_time(), the clock CLOCK_REALTIME_COARSE reads), so the age
// must be measured on that clock. The fine clock Go's time.Now reads keeps
// running when the coarse one stalls: in a VM whose timekeeping vCPU the host
// has descheduled, jiffies and the coarse clock stop while the other vCPUs
// run. Kernels before 5.18 have no stall detection (torvalds/linux
// a1ff03cd6fb9); the rocky8 cell's 4.18 is one. Measured there: the coarse
// clock read the same value at the start and the end of a 24 MiB rewrite,
// equal to the file's old ctime, so the rewrite moved no stat field and a
// torn read passed the bracket (#25247, run 47657116707).
//
// The default clock must therefore read between two CLOCK_REALTIME_COARSE
// samples taken around it. time.Now runs ahead of the coarse clock by up to a
// tick, so it fails this on nearly every sample.
func TestSettleClock_IsTheClockTheKernelStampsCtimeWith(t *testing.T) {
	now := clock.Load().now
	ahead := 0
	const samples = 200
	for range samples {
		lo := coarseNow(t)
		got := now()
		hi := coarseNow(t)
		if got.Before(lo) || got.After(hi) {
			ahead++
		}
	}
	if ahead > 0 {
		t.Fatalf("the settle clock read outside the kernel's coarse realtime clock on %d of %d samples: "+
			"it is not the clock ctime is stamped with, so a stalled coarse clock goes unseen", ahead, samples)
	}
}

// TestSettleClock_SleepsAtLeastOneCoarseTick: the stamp clock moves in whole
// ticks, so a file that has waited out most of its window can read one tick
// short until the next tick lands, and the remaining wait comes out at a few
// microseconds. Sleeping that literally burns every attempt inside one tick
// and refuses a file that was about to settle: on a loaded 32-core mint
// worker every young file in the commandrun and ebpf suites was refused in
// 10 ms that way. The default sleep therefore never waits less than the
// coarse clock's resolution.
func TestSettleClock_SleepsAtLeastOneCoarseTick(t *testing.T) {
	var res unix.Timespec
	if err := unix.ClockGetres(unix.CLOCK_REALTIME_COARSE, &res); err != nil {
		t.Fatalf("clock_getres(CLOCK_REALTIME_COARSE): %v", err)
	}
	tick := time.Duration(res.Nano())
	sleep := clock.Load().sleep
	for range 20 {
		start := time.Now()
		sleep(time.Microsecond)
		if took := time.Since(start); took < tick {
			t.Fatalf("a 1µs settle sleep returned after %s, under one coarse tick (%s): the next attempt reads the same tick", took, tick)
		}
	}
}

// TestSettleForRead_YoungFilesSettleOnTheDefaultClock is the end-to-end form:
// a file written just now settles on the real stamp clock, every time.
func TestSettleForRead_YoungFilesSettleOnTheDefaultClock(t *testing.T) {
	resetSettleWindows(t)
	path := filepath.Join(t.TempDir(), "tool")
	for i := range 100 {
		if err := os.WriteFile(path, []byte{byte(i)}, 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path) //nolint:gosec // G304: test fixture path
		if err != nil {
			t.Fatal(err)
		}
		_, err = SettleForRead(f)
		_ = f.Close()
		if err != nil {
			t.Fatalf("write %d: a file written just now did not settle on the default clock: %v", i, err)
		}
	}
}

// TestSettleForRead_StalledStampClockRefusesAFileTheWallClockCallsOld is the
// consequence end to end: the file is old on the wall clock, but the clock
// the kernel stamps with has not moved since its ctime, so the next write
// would carry the same ctime and the bracket could not see it. The settle
// must refuse rather than open a bracket it cannot close.
func TestSettleForRead_StalledStampClockRefusesAFileTheWallClockCallsOld(t *testing.T) {
	resetSettleWindows(t)
	path := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(path, []byte("content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path) //nolint:gosec // G304: test fixture path
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	stalled := ctimeOf(t, fi) // the coarse clock has not ticked since the write
	t.Cleanup(SetSettleClockForTesting(func() time.Time { return stalled }, func(time.Duration) {}))
	time.Sleep(SettleWindow + 20*time.Millisecond) // old on the wall clock

	if _, err := SettleForRead(f); !errors.Is(err, ErrWillNotSettle) {
		t.Fatalf("SettleForRead = %v, want ErrWillNotSettle: the stamp clock has not moved past the file's ctime", err)
	}
}

// TestSettleForRead_UnreadableStampClockRefuses: stampClockNow returns the
// zero time when CLOCK_REALTIME_COARSE cannot be read. That must make every
// file look young (a large negative age) so the settle refuses; a clock that
// could not be read is never an answer that admits a read.
func TestSettleForRead_UnreadableStampClockRefuses(t *testing.T) {
	resetSettleWindows(t)
	path := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(path, []byte("content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path) //nolint:gosec // G304: test fixture path
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var slept time.Duration
	t.Cleanup(SetSettleClockForTesting(func() time.Time { return time.Time{} }, func(d time.Duration) { slept += d }))

	if _, err := SettleForRead(f); !errors.Is(err, ErrWillNotSettle) {
		t.Fatalf("SettleForRead = %v, want ErrWillNotSettle when the stamp clock reads the zero time", err)
	}
	if limit := time.Duration(settleAttempts) * SettleWindow; slept > limit {
		t.Fatalf("slept %s before refusing, want at most %s: a zero clock must not stall the trace", slept, limit)
	}
}

// TestSettleForRead_WaitsOutAStampClockStall: on the rocky8 (4.18) cell the
// stamp clock was measured standing still for up to 220 ms (#25247), and its
// settle window is the 10 ms floor. Six waits of the rest of that window spent
// 60 ms inside one stall, so a quiet file written just before it was refused
// with ErrWillNotSettle (kernel matrix run 48401775366: three digest tests,
// 0.06 s each). A wait through which the clock did not move must be long
// enough that the attempts outlast such a stall.
func TestSettleForRead_WaitsOutAStampClockStall(t *testing.T) {
	withProbe(t, func(string, uint64) (time.Duration, error) { return time.Millisecond, nil }) // the 10 ms floor, as HZ=1000 measures
	path := filepath.Join(t.TempDir(), "quiet")
	if err := os.WriteFile(path, []byte("quiet\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path) //nolint:gosec // G304: test fixture path
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	ctime := ctimeOf(t, fi)
	const stall = 220 * time.Millisecond // the longest measured on rocky8
	var slept time.Duration
	t.Cleanup(SetSettleClockForTesting(
		func() time.Time {
			if slept < stall {
				return ctime // the clock stands still from the write on
			}
			return ctime.Add(slept)
		},
		func(d time.Duration) { slept += d },
	))

	if _, err := SettleForRead(f); err != nil {
		t.Fatalf("SettleForRead = %v after %s of waiting, want the stat once the %s stall ends: the file was written once and never again", err, slept, stall)
	}
}
