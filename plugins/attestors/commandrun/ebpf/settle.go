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

// Settling a file before a bracketed read. Portable, because the program
// record (commandrun's program_record.go) hashes argv[0] on every platform, not
// only under the Linux tracers that first needed it. The change-time source is
// per OS: settle_ctime_linux.go, settle_ctime_darwin.go, settle_ctime_other.go.

package ebpf

import (
	"errors"
	"os"
	"sync/atomic"
	"time"
)

// SettleSleptNs is the total time SettleForRead has slept waiting for a file's
// ctime to leave the coarse-clock window, across the process. The ptrace
// tracer reports it in its profile (CILOCK_PTRACE_STATS) because on the tracer
// thread every nanosecond of it is a nanosecond no tracee is served.
var SettleSleptNs atomic.Int64

// SettleSleeps counts the sleeps behind SettleSleptNs.
var SettleSleeps atomic.Int64

// settleClock is the clock SettleForRead ages a file by and waits on.
type settleClock struct {
	now   func() time.Time
	sleep func(time.Duration)
}

// clock is the kernel's stamp clock unless a test has staged one
// (SetSettleClockForTesting); atomic, so a swap never races a reader.
var clock atomic.Pointer[settleClock]

// The default reads the clock the kernel stamps ctime with (stampClockNow),
// because the age that matters is the one the NEXT write's stamp will show,
// and sleeps at least one tick of it (stampClockSleep).
func init() { clock.Store(&settleClock{now: stampClockNow, sleep: stampClockSleep}) }

// SetSettleClockForTesting makes SettleForRead read the time from now and wait
// through sleep, and returns the function that restores the default clock. It
// lets a test stage a file's age exactly: on the wall clock a slow machine
// ages a fixture past the window before the call, and the wait the test sets
// out to observe never happens. For tests only; nothing in production calls it.
func SetSettleClockForTesting(now func() time.Time, sleep func(time.Duration)) (restore func()) {
	prev := clock.Swap(&settleClock{now: now, sleep: sleep})
	return func() { clock.Store(prev) }
}

// SettleWindow is how far a file's ctime must be in the past before a
// bracketed read of it can OBSERVE a write(2) that lands DURING that read.
//
// The bracket compares (device, inode, ctime, size) either side of the read.
// ctime comes from the coarse clock, which advances once per tick, so a write
// at time W is stamped no earlier than W minus one tick. If the pre-read
// stat is taken at S and the file's ctime is C, then any write after S is
// stamped at least S minus one tick; for that to be distinguishable from C we
// need S - C to exceed one tick. Waiting until it does is what widens the
// bracket to cover the same-tick case: the ambiguity was never inherent to
// stat, it was inherent to statting a file that had just been written.
//
// S is read from that same coarse clock (stampClockNow), never from the fine
// clock time.Now reads. The two drift apart when the coarse clock stalls: in
// a VM whose timekeeping vCPU the host has descheduled, jiffies stop while
// the other vCPUs keep running. Kernels before 5.18 never detect the stall
// (torvalds/linux a1ff03cd6fb9), later ones only after five ticks. On the
// rocky8 (4.18) kernel-matrix cell the coarse clock was measured standing
// still for 95 and 220 ms; writes that began 88 and 167 ms after the file's
// ctime on the fine clock were stamped with that same ctime, and torn reads
// passed the bracket (#25247, kernel matrix run 47657116707).
//
// What waiting does NOT do is make ctime a content version. A store through
// a writable mapping the tracee already holds updates no timestamp at all --
// the stamp belongs to the write fault that first dirtied the page, which
// may have happened long before -- so it is invisible however long the wait
// is. Nor does it cover a write(2) that stamped ctime and then stalled: ext4
// updates the timestamp before copying the caller's bytes, so the copy can
// land inside our read with no second stamp. This constant buys coverage of
// write(2) calls that BEGIN after the pre-read stat, and nothing beyond
// that; see TOCTOUStable for both residuals and commandrun's digestForPath
// for the consequence (no digest is memoised, and the measured cost of that
// on the hashing path, with the workload it was measured on).
//
// The value is a whole coarse-clock window rather than a bare tick so the
// margin does not depend on the kernel's CONFIG_HZ (10 ms at HZ=100, 4 ms at
// HZ=250, 1 ms at HZ=1000; consecutive writes measured ~2 ms apart on 6.8).
//
// It is the CEILING. SettleForRead waits the window for the file's own
// filesystem (settle_window_linux.go): twice the ctime step measured there,
// never more than this, and exactly this wherever the step cannot be measured.
const SettleWindow = 50 * time.Millisecond

// settleAttempts bounds the wait. A file being rewritten in a loop never
// settles, and a hasher that waits forever on it stalls the trace, so the
// wait is capped and the read is refused instead.
//
// A wait through which the stamp clock did not move is the full SettleWindow
// rather than the rest of the file's window, so the cap outlasts a stall of up
// to settleAttempts * SettleWindow (300 ms). On the rocky8 (4.18) cell, whose
// window is the 10 ms floor, six partial waits spanned 60 ms, and a quiet file
// written just before a stall was refused (kernel matrix run 48401775366).
const settleAttempts = 6

// ErrWillNotSettle reports a file whose ctime kept moving through
// settleAttempts waits. It is a refusal, not a degraded success: no digest is
// produced, because the pre-read fstat a bracket needs cannot be taken on a
// settled file, so a read of it could not be compared.
//
// Note what it does NOT say: that the contents were changing. Metadata-only
// churn (a chmod loop) moves ctime too. What is established is the inability
// to settle, which is enough to refuse and not enough to describe.
var ErrWillNotSettle = errors.New("file still being written after settle attempts; its ctime keeps moving, so a read of it cannot be compared against a settled identity")

// EffectiveSettleWindow is the window SettleForRead waits on the file behind f:
// the ceiling SettleWindow, or less where the file's filesystem was measured.
// The first call for a filesystem pays for its measurement.
func EffectiveSettleWindow(f *os.File) (time.Duration, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return settleWindowFor(f, fi), nil
}

// SettleForRead blocks until the descriptor's ctime is older than
// SettleWindow and returns the fstat taken at that point. That fstat is the
// one a caller must open its bracket with; taking it any earlier is what
// made the bracket unable to see a same-size rewrite inside one tick.
//
// It returns as soon as the file is already settled, which is the common
// case: a build mostly reads files it wrote long ago or never wrote at all.
func SettleForRead(f *os.File) (os.FileInfo, error) {
	c := clock.Load()
	var prev time.Time
	for attempt := 0; ; attempt++ {
		at := c.now()
		fi, err := f.Stat()
		if err != nil {
			return nil, err
		}
		ctime, ok := changeTime(fi)
		if !ok {
			// No kernel change time: nothing to settle against, and the
			// caller's bracket cannot be evaluated either.
			return fi, nil
		}
		age := at.Sub(ctime)
		if age >= SettleWindow {
			return fi, nil // older than the ceiling: no probe, no wait
		}
		window := settleWindowFor(f, fi)
		// A ctime in the future (clock skew, granularity, or the zero time
		// stampClockNow returns when the clock cannot be read) is a negative
		// age. Wait the whole window then, rather than window - age, which
		// for an age near the minimum Duration overflows to a negative wait
		// and would return the stat unsettled.
		wait := window
		if age > 0 {
			wait = window - age
		}
		if wait <= 0 {
			return fi, nil
		}
		if attempt > 0 && !at.After(prev) {
			// The stamp clock has not ticked through the last wait: it has
			// stalled (#25247). Waiting the rest of a small window only
			// spends the attempts inside the stall; wait the ceiling, so the
			// attempts cover a stall of up to settleAttempts * SettleWindow.
			wait = SettleWindow
		}
		prev = at
		if attempt >= settleAttempts {
			return nil, ErrWillNotSettle
		}
		SettleSleeps.Add(1)
		SettleSleptNs.Add(int64(wait))
		c.sleep(wait)
	}
}
