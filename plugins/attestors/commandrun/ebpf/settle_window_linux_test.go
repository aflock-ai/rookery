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

// The settle window is the time a file's ctime must be in the past before a
// bracketed read can observe a write that begins after the pre-read stat. It
// is one coarse-clock tick plus margin, so what it has to cover is that
// filesystem's ctime granularity, not a constant. These tests pin the
// conditions under which a window shorter than SettleWindow is allowed:
//
//	(1) measured on the file's own filesystem, per st_dev
//	(2) the largest step seen over several touches, not the first
//	(3) at least settleFloor, whatever was measured
//	(4) a filesystem too coarse to observe, or a probe that fails, keeps the
//	    full SettleWindow
//	(5) the probe leaves nothing behind in the directory it probed
//
// and that SettleForRead waits the window it computed, no less.

package ebpf

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func resetSettleWindows(t *testing.T) {
	t.Helper()
	clear := func() {
		settleWindows.Range(func(k, _ any) bool { settleWindows.Delete(k); return true })
	}
	clear()
	t.Cleanup(clear)
}

func withProbe(t *testing.T, fn func(dir string, dev uint64) (time.Duration, error)) {
	t.Helper()
	resetSettleWindows(t)
	prev := settleProbe
	settleProbe = fn
	t.Cleanup(func() { settleProbe = prev })
}

func devOf(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return uint64(fi.Sys().(*syscall.Stat_t).Dev) //nolint:unconvert // width differs across GOARCH
}

func freshFile(t *testing.T, dir, name string) (*os.File, os.FileInfo) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("just written\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return f, fi
}

// (3) and the arithmetic: twice the granularity, floored, capped at the full
// window.
func TestWindowFromGranularity(t *testing.T) {
	for _, c := range []struct {
		name string
		g    time.Duration
		want time.Duration
	}{
		{"multigrain, effectively exact", 3 * time.Microsecond, settleFloor},
		{"HZ=1000", time.Millisecond, settleFloor},
		{"HZ=250", 4 * time.Millisecond, settleFloor},
		{"HZ=250 with a lost tick", 8 * time.Millisecond, 16 * time.Millisecond},
		{"HZ=100", 10 * time.Millisecond, 20 * time.Millisecond},
		{"HZ=100 with a lost tick", 20 * time.Millisecond, 40 * time.Millisecond},
		{"twice it would pass the ceiling", 30 * time.Millisecond, SettleWindow},
		{"zero is not a measurement", 0, settleFloor},
	} {
		if got := windowFromGranularity(c.g); got != c.want {
			t.Errorf("%s: windowFromGranularity(%v) = %v, want %v", c.name, c.g, got, c.want)
		}
		if got := windowFromGranularity(c.g); got < settleFloor || got > SettleWindow {
			t.Errorf("%s: window %v is outside [%v, %v]", c.name, got, settleFloor, SettleWindow)
		}
	}
}

// (2) The granularity is the largest step between distinct stamps, because a
// tick the timer interrupt was late for is a step of two ticks and the window
// must cover the worst the probe saw.
func TestGranularityIsTheLargestStep(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	at := func(ms int) time.Time { return base.Add(time.Duration(ms) * time.Millisecond) }
	got := largestStep([]time.Time{at(0), at(4), at(8), at(16), at(20)})
	if want := 8 * time.Millisecond; got != want {
		t.Fatalf("largest step = %v, want %v (the late tick between 8 and 16)", got, want)
	}
}

// (1) The window belongs to the filesystem. Two devices get two probes and two
// answers, and a device is probed once however many files are settled on it.
func TestWindowIsMeasuredPerDevice(t *testing.T) {
	disk := t.TempDir()
	shm := "/dev/shm"
	if _, err := os.Stat(shm); err != nil || devOf(t, shm) == devOf(t, disk) {
		t.Skip("need two filesystems: /dev/shm is missing or shares a device with the temp dir")
	}
	probed := map[string]int{}
	withProbe(t, func(dir string, dev uint64) (time.Duration, error) {
		probed[dir]++
		if devOf(t, dir) != dev {
			t.Errorf("probe for %s was asked to measure device %d, which is not its device %d", dir, dev, devOf(t, dir))
		}
		if dev == devOf(t, shm) {
			return 20 * time.Millisecond, nil // a slow-ticking filesystem
		}
		return 2 * time.Millisecond, nil
	})
	fa, fia := freshFile(t, disk, "a")
	shmDir, err := os.MkdirTemp(shm, "settle-window-")
	if err != nil {
		t.Skip("cannot write /dev/shm:", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shmDir) })
	fb, fib := freshFile(t, shmDir, "b")

	wa, wb := settleWindowFor(fa, fia), settleWindowFor(fb, fib)
	if wa != settleFloor {
		t.Errorf("window on the 2 ms filesystem = %v, want the floor %v", wa, settleFloor)
	}
	if wb != 40*time.Millisecond {
		t.Errorf("window on the 20 ms filesystem = %v, want 40ms: the first filesystem's answer was reused for the second", wb)
	}
	_ = settleWindowFor(fa, fia)
	_ = settleWindowFor(fb, fib)
	for dir, n := range probed {
		if n != 1 {
			t.Errorf("%s was probed %d times; a device is measured once", dir, n)
		}
	}
	if len(probed) != 2 {
		t.Errorf("probed %v, want exactly one directory per device", probed)
	}
}

// (4) Nothing short of a successful, observed measurement shortens the window.
func TestUnmeasurableFilesystemKeepsTheFullWindow(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
	}{
		{"probe failed", errors.New("O_TMPFILE: operation not supported")},
		{"granularity too coarse to observe", errCoarseGranularity},
	} {
		t.Run(c.name, func(t *testing.T) {
			withProbe(t, func(string, uint64) (time.Duration, error) { return 0, c.err })
			f, fi := freshFile(t, t.TempDir(), "f")
			if got := settleWindowFor(f, fi); got != SettleWindow {
				t.Fatalf("window = %v after %q, want the full %v: a guess shorter than the ceiling is never given", got, c.err, SettleWindow)
			}
		})
	}
}

// The window is measured whatever the environment says: CILOCK_SETTLE_PROBE,
// which once kept the full window for every file, is read by nothing.
func TestSettleWindowIsMeasuredWhateverTheEnvironmentSays(t *testing.T) {
	t.Setenv("CILOCK_SETTLE_PROBE", "off")
	called := false
	withProbe(t, func(string, uint64) (time.Duration, error) { called = true; return 4 * time.Millisecond, nil })
	f, fi := freshFile(t, t.TempDir(), "f")
	if got, want := settleWindowFor(f, fi), windowFromGranularity(4*time.Millisecond); got != want {
		t.Fatalf("window = %v with CILOCK_SETTLE_PROBE=off, want the measured %v", got, want)
	}
	if !called {
		t.Fatal("the probe did not run with CILOCK_SETTLE_PROBE=off")
	}
}

// SettleForRead waits the window it computed: no less (the returned stat is at
// least that old, which is the guarantee the bracket relies on) and, for the
// speedup to exist, not the full ceiling. The wait is read from the sleep the
// code REQUESTED (SettleSleptNs), not from wall time: a descheduled test
// process would make a wall-clock ceiling fail against a correct
// implementation.
func TestSettleForReadWaitsTheProbedWindow(t *testing.T) {
	withProbe(t, func(string, uint64) (time.Duration, error) { return 2 * time.Millisecond, nil })
	f, fi := freshFile(t, t.TempDir(), "fresh")
	c := stageAge(t, fi) // a slow machine can no longer age it past the window first
	settled, err := SettleForRead(f)
	requested := c.waited()
	if err != nil {
		t.Fatalf("SettleForRead: %v", err)
	}
	if got := c.ageOf(t, settled); got < settleFloor {
		t.Fatalf("returned a stat only %v old; the probed window is %v and a bracket on a younger stat cannot see a write inside the tick", got, settleFloor)
	}
	if requested >= SettleWindow-5*time.Millisecond {
		t.Fatalf("requested %v of sleep for a filesystem whose window is %v: the probe bought nothing", requested, settleFloor)
	}
}

// A file that is already older than the full window never reaches the probe:
// the common case pays nothing, including no probe.
func TestAgedFileNeverProbes(t *testing.T) {
	called := false
	withProbe(t, func(string, uint64) (time.Duration, error) { called = true; return time.Millisecond, nil })
	f, fi := freshFile(t, t.TempDir(), "old")
	time.Sleep(SettleWindow + 20*time.Millisecond)
	_ = fi
	if _, err := SettleForRead(f); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("an aged file triggered a probe")
	}
}

// (5) The real probe measures the filesystem it runs on, finishes within its
// budget, and leaves no entry in the directory and no change to its mtime.
func TestRealProbeLeavesNothingBehind(t *testing.T) {
	dir := t.TempDir()
	before, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := probeCtimeGranularity(dir, devOf(t, dir))
	if err != nil {
		t.Skipf("this filesystem cannot be probed (%v); the full window applies there", err)
	}
	// A scheduling stall can stretch one step past half the ceiling and still
	// deliver five stamps in budget; the window is what is bounded, not the
	// step.
	if g <= 0 {
		t.Errorf("granularity %v, want positive", g)
	}
	if w := windowFromGranularity(g); w < settleFloor || w > SettleWindow {
		t.Errorf("window %v from step %v is outside [%v, %v]", w, g, settleFloor, SettleWindow)
	}
	// The budget is enforced inside the probe (its deadline), so a wall-clock
	// ceiling here would only measure the scheduler; it is not asserted.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("the probe left %d entries in %s", len(entries), dir)
	}
	after, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("the probe changed the directory's mtime: %v -> %v", before.ModTime(), after.ModTime())
	}
}

// The probe measures the device it was asked about. A directory replaced
// between the choice by name and the open (a symlink to another filesystem)
// yields a file on the wrong device, which is refused rather than cached as
// the asked-for device's window.
func TestProbeRefusesAFileOnAnotherDevice(t *testing.T) {
	dir := t.TempDir()
	shm := "/dev/shm"
	if fi, err := os.Stat(shm); err != nil || !fi.IsDir() || devOf(t, shm) == devOf(t, dir) {
		t.Skip("need two filesystems: /dev/shm is missing or shares a device with the temp dir")
	}
	// Ask for the temp dir's device while the name now points at /dev/shm.
	link := filepath.Join(dir, "swapped")
	if err := os.Symlink(shm, link); err != nil {
		t.Skip("no symlinks:", err)
	}
	_, err := probeCtimeGranularity(link, devOf(t, dir))
	if !errors.Is(err, errProbeDeviceMismatch) {
		t.Fatalf("probe through a directory on another device returned %v, want errProbeDeviceMismatch", err)
	}
	// And the window for a file on the temp dir's device stays the full
	// ceiling when every probe directory is swapped away like that.
	resetSettleWindows(t)
	prev := settleProbe
	settleProbe = func(string, uint64) (time.Duration, error) { return probeCtimeGranularity(link, devOf(t, dir)) }
	t.Cleanup(func() { settleProbe = prev })
	f, fi := freshFile(t, dir, "f")
	if got := settleWindowFor(f, fi); got != SettleWindow {
		t.Fatalf("window = %v after a device-mismatched probe, want the full %v", got, SettleWindow)
	}
}
