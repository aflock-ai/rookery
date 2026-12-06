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
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// changeTime is the inode change time (st_ctim) of an fstat result.
func changeTime(fi os.FileInfo) (time.Time, bool) {
	sys, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return time.Time{}, false
	}
	//nolint:unconvert // Stat_t field widths differ across GOARCH.
	return time.Unix(int64(sys.Ctim.Sec), int64(sys.Ctim.Nsec)), true
}

// stampClockNow is the time the kernel would stamp a write with now: its
// coarse realtime clock, which current_time() reads for ctime and
// CLOCK_REALTIME_COARSE exposes. SettleForRead ages a file on this clock, not
// on time.Now, because the two diverge when the coarse clock stalls (a VM
// whose timekeeping vCPU the host has descheduled stops jiffies while the
// other vCPUs run). A file the fine clock calls old can then still share its
// ctime with the next write, which the bracket cannot see. A failed read
// returns the zero time, which makes every file look young: the settle waits
// and then refuses, so the error never admits a read.
func stampClockNow() time.Time {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_REALTIME_COARSE, &ts); err != nil {
		return time.Time{}
	}
	return time.Unix(ts.Unix())
}

// stampClockTick is the resolution of the stamp clock, one tick: 1 ms at
// HZ=1000, 4 ms at HZ=250, 10 ms at HZ=100. Read once; a kernel does not
// change its tick while it runs.
var stampClockTick = func() time.Duration {
	var res unix.Timespec
	if err := unix.ClockGetres(unix.CLOCK_REALTIME_COARSE, &res); err != nil || res.Nano() <= 0 {
		return settleFloor // the slowest tick a supported kernel is built with
	}
	return time.Duration(res.Nano())
}()

// stampClockSleep waits d, and never less than one tick of the stamp clock.
// The clock moves in whole ticks, so a file that has waited out most of its
// window can read a tick short until the next tick lands, and the remaining
// wait comes out at microseconds. Sleeping that literally spends the settle's
// attempts inside one tick and refuses a file that was about to settle.
func stampClockSleep(d time.Duration) { time.Sleep(max(d, stampClockTick)) }
