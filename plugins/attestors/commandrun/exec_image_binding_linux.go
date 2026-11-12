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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The eBPF backend's proof that the bytes it hashed are the bytes the loader
// mapped (docs/design/planned/ebpf-exec-image-binding.md). The kernel records
// the image inode's (dev, ino, ctime, size) at exec, in the loader's context.
// Userspace hashes through one descriptor and compares the post-read identity
// of that descriptor with the kernel's record. Equal on every field, with the
// file untouched for 2 seconds before the exec, on a filesystem and kernel
// that protect a mapped image, is mapped-image. Anything else is a labelled
// path hash.

// execImageAgeMargin is how much older than the exec the image's ctime must
// be. A write after the exec is stamped with the coarse clock at or after the
// tick the exec ran in, so a ctime equal to the kernel's record can only
// survive a later write if the record was itself stamped in the exec's tick.
// Two seconds covers any tick (at most 10 ms at HZ=100); the conversion of
// the event's monotonic stamp to wall-clock time errs only earlier, and
// refuses where it cannot (execRealtime), so it can refuse but never certify. A clock step
// between the exec and the conversion needs CAP_SYS_TIME, which is root and
// outside this proof, as it is for the read bracket (file_hashing.go).
const execImageAgeMargin = 2 * time.Second

// kernelImageState is the kernel's record of the exec'd image inode: what the
// event carries beside its (dev, ino). valid is false when the kernel did not
// capture a state (ebpf.ExecveEvent.ImageStateValid).
type kernelImageState struct {
	valid     bool
	dev, ino  uint64
	ctimeSec  int64
	ctimeNsec int64
	size      uint64
}

// hashedImage is what the descriptor that was hashed turned out to be: its
// post-read identity (the bracket has compared it equal to the pre-read one)
// and whether it is a linked file on a filesystem the kernel serves.
type hashedImage struct {
	id       fileIdentity
	kernelFS bool
}

// execImageBound reports whether the hash of hashed is of the image the
// kernel mapped for this exec: every field the kernel recorded equals what
// the hashed descriptor reports, the image was untouched for
// execImageAgeMargin before the exec, and the filesystem and the running
// kernel are ones where a mapped image cannot be written. execAt is the
// exec's wall-clock time; the zero time is "unknown" and refuses.
//
// A false answer never says the image changed, only that this producer cannot
// show it did not.
func execImageBound(k kernelImageState, h hashedImage, execAt time.Time, protection imageProtection) bool {
	if !k.valid || execAt.IsZero() || !h.kernelFS || protection != protectionGuaranteed {
		return false
	}
	if h.id.dev != k.dev || h.id.ino != k.ino || h.id.ctimeSec != k.ctimeSec || h.id.ctimeNsec != k.ctimeNsec ||
		h.id.size < 0 || uint64(h.id.size) != k.size {
		return false
	}
	// C0 <= execAt - margin. A ctime in the future of the exec is as refused
	// as a fresh one.
	ctime := time.Unix(k.ctimeSec, k.ctimeNsec)
	return !ctime.After(execAt.Add(-execImageAgeMargin))
}

// execRealtime converts an event's bpf_ktime_get_ns stamp (CLOCK_MONOTONIC)
// to wall-clock time. Every error in the conversion must make the answer
// earlier, never later: a later execAt lets a file rewritten in the exec's own
// tick look old enough. So the offset between the clocks is bracketed
// (realtimeOffset); a time namespace that shifts the monotonic clock cilock
// reads, but not the host clock the kernel program stamps with, refuses
// (timeNamespaceTrusted); and so does a suspend since base, the suspended
// time sampled before the child started, because CLOCK_REALTIME advances
// through a suspend and CLOCK_MONOTONIC does not (noSuspendSince).
// Zero for an event with no stamp, a clock that cannot be read, a shifted or
// unknown namespace, or a suspend; execImageBound refuses zero.
func execRealtime(monoNs uint64, base suspendSample) time.Time {
	if monoNs == 0 || !timeNamespaceTrusted() {
		return time.Time{}
	}
	var mono1, wall, mono2 unix.Timespec
	if clockGettime(unix.CLOCK_MONOTONIC, &mono1) != nil || clockGettime(unix.CLOCK_REALTIME, &wall) != nil ||
		clockGettime(unix.CLOCK_MONOTONIC, &mono2) != nil {
		return time.Time{}
	}
	// The suspended time is sampled after the conversion's clocks, as an upper
	// bound, so a suspend at any point up to the realtime read shows as growth
	// over base, a lower bound taken before the child started.
	if !noSuspendSince(base, sampleSuspendUpper()) {
		return time.Time{}
	}
	return time.Unix(0, int64(monoNs)+realtimeOffset(mono1.Nano(), wall.Nano(), mono2.Nano())) //nolint:gosec // a monotonic stamp is far below 2^63 ns
}

// clockGettime reads a clock; tests script it.
var clockGettime = unix.ClockGettime

// suspendTolerance is how much the suspended time may appear to grow between
// two samples without a suspend: the two clocks are read one after the other.
// Well under execImageAgeMargin, so an undetected suspend cannot carry a
// same-tick ctime past the age check.
const suspendTolerance = 100 * time.Millisecond

// sampleSuspend is a lower bound of the time suspended so far: boottime is
// read before monotonic, so a delay between the two reads can only make
// boot-mono smaller than the true value. The baseline taken before the child
// starts is this one: a pause in it lowers the baseline and can only make a
// later suspend look longer, never hide one.
func sampleSuspend() suspendSample {
	var mono, boot unix.Timespec
	if clockGettime(unix.CLOCK_BOOTTIME, &boot) != nil || clockGettime(unix.CLOCK_MONOTONIC, &mono) != nil {
		return suspendSample{}
	}
	return suspendSample{ns: boot.Nano() - mono.Nano(), valid: true}
}

// sampleSuspendUpper is an upper bound of the time suspended so far:
// monotonic is read before boottime, so a delay between them, or a suspend,
// can only make boot-mono larger.
func sampleSuspendUpper() suspendSample {
	var mono, boot unix.Timespec
	if clockGettime(unix.CLOCK_MONOTONIC, &mono) != nil || clockGettime(unix.CLOCK_BOOTTIME, &boot) != nil {
		return suspendSample{}
	}
	return suspendSample{ns: boot.Nano() - mono.Nano(), valid: true}
}

// noSuspendSince is true when both samples were read and the system was not
// suspended between them.
func noSuspendSince(base, now suspendSample) bool {
	return base.valid && now.valid && now.ns-base.ns <= int64(suspendTolerance)
}

// nsLink is one /proc/self/ns link as readlink returned it.
type nsLink struct {
	link string
	err  error
}

// readTimeNamespaces reads this process's time namespace and the one its
// children get (kernels with CONFIG_TIME_NS, 5.6+).
var readTimeNamespaces = func() (cur, child nsLink) {
	c, cerr := os.Readlink("/proc/self/ns/time")
	k, kerr := os.Readlink("/proc/self/ns/time_for_children")
	return nsLink{c, cerr}, nsLink{k, kerr}
}

// sameTimeNamespace reports whether the namespace this process reads its
// clocks in is the one timens_offsets describes (time_for_children). After
// unshare(CLONE_NEWTIME) they differ. Neither link existing is a kernel with
// no time namespaces; anything else unreadable is not known to be the same.
func sameTimeNamespace(cur, child nsLink) bool {
	if errors.Is(cur.err, fs.ErrNotExist) && errors.Is(child.err, fs.ErrNotExist) {
		return true
	}
	return cur.err == nil && child.err == nil && cur.link != "" && cur.link == child.link
}

// timeNamespaceTrusted is true when CLOCK_MONOTONIC as this process reads it
// is the host's: its time namespace is the one timens_offsets describes, and
// that file shows no monotonic shift.
func timeNamespaceTrusted() bool {
	cur, child := readTimeNamespaces()
	return sameTimeNamespace(cur, child) && monotonicUnshifted(readTimensOffsets())
}

// realtimeOffset is CLOCK_REALTIME minus CLOCK_MONOTONIC from a realtime read
// taken between two monotonic reads. The realtime read happened at some
// monotonic instant in [mono1, mono2], so the offset is in
// [wall-mono2, wall-mono1]; the smaller bound is returned, which a pause
// anywhere among the reads can only make smaller.
func realtimeOffset(mono1, wall, mono2 int64) int64 {
	return wall - max(mono1, mono2)
}

// readTimensOffsets reads this process's time namespace offsets (kernels with
// CONFIG_TIME_NS, 5.6+).
var readTimensOffsets = func() ([]byte, error) { return os.ReadFile("/proc/self/timens_offsets") }

// monotonicUnshifted reports whether the offsets file shows no monotonic
// shift for the namespace it describes (time_for_children, which
// timeNamespaceTrusted requires to be this process's own). A kernel with
// no time namespaces has no offsets file, so its clock is the host's. Any
// other read error, a missing or malformed monotonic line, two of them, or a
// nonzero offset is not known to be unshifted.
func monotonicUnshifted(content []byte, err error) bool {
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	seen := 0
	for _, line := range strings.Split(string(content), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "monotonic" {
			continue
		}
		seen++
		if len(f) != 3 {
			return false
		}
		sec, err1 := strconv.ParseInt(f[1], 10, 64)
		nsec, err2 := strconv.ParseInt(f[2], 10, 64)
		if err1 != nil || err2 != nil || sec != 0 || nsec != 0 {
			return false
		}
	}
	return seen == 1
}

// descriptorOnKernelOwnedFS reports whether f is a linked regular file on a
// filesystem the kernel serves (kernelOwnsTheBytes), asked of the descriptor
// itself through its /proc/self/fd link so a name swapped meanwhile changes
// nothing. An unlinked file (nlink 0) is refused: nothing names it, and an
// unsealed memfd stays writable to whoever still holds a descriptor.
func descriptorOnKernelOwnedFS(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	sys, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || sys.Nlink == 0 {
		return false
	}
	owned, known := imageFilesystemProbe(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	return known && owned
}
