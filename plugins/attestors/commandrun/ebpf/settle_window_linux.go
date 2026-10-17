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
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The settle window, per filesystem.
//
// SettleWindow (50 ms) is a ceiling chosen so the margin does not depend on
// CONFIG_HZ. On ext4, xfs, btrfs and tmpfs the ctime it guards is stamped from
// the coarse clock, which steps once per tick: 4 ms at HZ=250. Waiting 50 ms
// for every file written in the last 50 ms is 12 ticks where 2 or 3 are needed,
// and a build reads files it wrote moments ago all the time (the assembler
// reads the compiler's temporary file, the linker reads every object file), so
// on the ptrace backend the wait was 14 of 49 seconds of a redis build.
//
// What the window has to cover is that filesystem's step, so it is measured:
// create an unnamed file (O_TMPFILE: no directory entry, no directory mtime
// change) on the same device, touch it repeatedly, and read the largest step
// between distinct ctimes. The window is twice that step, never below
// settleFloor, never above SettleWindow. Where the step cannot be observed in
// the probe's budget (a filesystem with one-second stamps, a coarse network
// mount), where O_TMPFILE is refused, or where anything else goes wrong, the
// window stays the full SettleWindow: a guess shorter than the ceiling is never
// given.

// EnvVarSettleProbe set to "off" keeps the full SettleWindow for every file.
const EnvVarSettleProbe = "CILOCK_SETTLE_PROBE"

const (
	// settleFloor is the shortest window ever used: one tick at HZ=100, the
	// slowest tick a supported kernel is built with.
	settleFloor = 10 * time.Millisecond
	// probeBudget bounds one probe. Five distinct stamps take about 16 ms at
	// HZ=250 and 40 ms at HZ=100; a filesystem that does not show five in this
	// time has a step of about 20 ms or more, and keeps the full window.
	probeBudget = 80 * time.Millisecond
	// probeStamps is how many distinct ctimes the probe collects, so four steps
	// are compared.
	probeStamps = 5
)

// errCoarseGranularity: fewer than probeStamps distinct stamps in the budget.
var errCoarseGranularity = errors.New("ctime step too coarse to observe within the probe budget")

type windowEntry struct {
	once   sync.Once
	window time.Duration
}

// settleWindows caches the window by st_dev.
var settleWindows sync.Map

// settleProbe measures the ctime step of the filesystem dir is on, which must
// be device dev. A variable so tests can present filesystems the machine
// running them does not have.
var settleProbe = probeCtimeGranularity

// errProbeDeviceMismatch: the file the probe created is not on the device the
// window is being measured for (the directory was replaced under the probe).
var errProbeDeviceMismatch = errors.New("probe file is on a different device than the one being measured")

// windowFromGranularity is twice the step, within [settleFloor, SettleWindow].
func windowFromGranularity(g time.Duration) time.Duration {
	w := 2 * g
	if w < settleFloor {
		return settleFloor
	}
	if w > SettleWindow {
		return SettleWindow
	}
	return w
}

// largestStep is the largest gap between consecutive stamps.
func largestStep(stamps []time.Time) time.Duration {
	var best time.Duration
	for i := 1; i < len(stamps); i++ {
		if d := stamps[i].Sub(stamps[i-1]); d > best {
			best = d
		}
	}
	return best
}

// probeCtimeGranularity touches an unnamed file in dir until it has seen
// probeStamps distinct ctimes and returns the largest step between them. The
// file is checked to be on device dev: dir was chosen by name, and a name can
// be replaced (a symlink to another filesystem) between that choice and the
// open, which would cache the other filesystem's step under dev.
func probeCtimeGranularity(dir string, dev uint64) (time.Duration, error) {
	fd, err := unix.Open(dir, unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return 0, fmt.Errorf("O_TMPFILE in %s: %w", dir, err)
	}
	defer func() { _ = unix.Close(fd) }()
	var at unix.Stat_t
	if err := unix.Fstat(fd, &at); err != nil {
		return 0, err
	}
	if uint64(at.Dev) != dev { //nolint:unconvert // Stat_t.Dev width differs across GOARCH
		return 0, errProbeDeviceMismatch
	}
	deadline := time.Now().Add(probeBudget)
	stamps := make([]time.Time, 0, probeStamps)
	one := []byte{0}
	for len(stamps) < probeStamps && time.Now().Before(deadline) {
		if _, err := unix.Write(fd, one); err != nil {
			return 0, err
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return 0, err
		}
		c := time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec)) //nolint:unconvert // Stat_t field widths differ across GOARCH
		if n := len(stamps); n == 0 || !c.Equal(stamps[n-1]) {
			stamps = append(stamps, c)
		}
	}
	if len(stamps) < probeStamps {
		return 0, errCoarseGranularity
	}
	return largestStep(stamps), nil
}

// settleWindowFor is the window for the file f (whose fstat is fi): measured
// once per st_dev, the full SettleWindow whenever it cannot be.
func settleWindowFor(f *os.File, fi os.FileInfo) time.Duration {
	if strings.EqualFold(strings.TrimSpace(os.Getenv(EnvVarSettleProbe)), "off") {
		return SettleWindow
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return SettleWindow
	}
	dev := uint64(st.Dev) //nolint:unconvert // Stat_t.Dev width differs across GOARCH
	v, _ := settleWindows.LoadOrStore(dev, &windowEntry{})
	e, ok := v.(*windowEntry)
	if !ok {
		return SettleWindow
	}
	e.once.Do(func() { e.window = measureWindow(f, dev) })
	return e.window
}

// measureWindow probes the first directory on device dev that can be probed:
// the one holding the file, then the temp directory.
func measureWindow(f *os.File, dev uint64) time.Duration {
	for _, dir := range probeDirs(f, dev) {
		g, err := settleProbe(dir, dev)
		switch {
		case err == nil:
			return windowFromGranularity(g)
		case errors.Is(err, errCoarseGranularity):
			return SettleWindow // the same filesystem answers the same way
		}
	}
	return SettleWindow
}

// probeDirs lists directories on device dev to try, best first.
func probeDirs(f *os.File, dev uint64) []string {
	var dirs []string
	if p := pathOfFile(f); p != "" {
		dirs = append(dirs, filepath.Dir(p))
	}
	dirs = append(dirs, os.TempDir())
	out := dirs[:0]
	seen := map[string]bool{}
	for _, d := range dirs {
		if seen[d] {
			continue
		}
		seen[d] = true
		fi, err := os.Stat(d)
		if err != nil || !fi.IsDir() {
			continue
		}
		if s, ok := fi.Sys().(*syscall.Stat_t); ok && uint64(s.Dev) == dev { //nolint:unconvert // Stat_t.Dev width differs across GOARCH
			out = append(out, d)
		}
	}
	return out
}

// pathOfFile is the absolute path behind f, read from /proc/self/fd without
// touching f's blocking mode (File.Fd would switch it).
func pathOfFile(f *os.File) string {
	rc, err := f.SyscallConn()
	if err != nil {
		return ""
	}
	var p string
	_ = rc.Control(func(fd uintptr) {
		target, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
		if err == nil && filepath.IsAbs(target) && !strings.HasSuffix(target, " (deleted)") {
			p = target
		}
	})
	return p
}
