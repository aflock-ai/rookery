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
	"sort"
	"strings"

	"github.com/cilium/ebpf"
)

// The write watch (#24600): for each file the fanotify handler hashed, a count
// of the events a write after the hash must pass, kept by the fan_watch map
// (fan_watch_note in openat_kprobe.bpf.c). The handler arms a file before it
// hashes it (ArmWriteWatch) and the harvest compares the count at the end of
// the trace (WriteWatchCount): a moved count is a write in the window.
//
// Why these hooks see every such write. A write needs write access to the
// inode, by a struct file (a descriptor or a shared writable mapping, which
// holds one) or by truncate(2) on a path. A file opened for write after the
// arm passes the open witness with i_writecount above 0, its own open counted.
// One opened before it is either still open when a later open of the file
// completes (the build's read opens, every one of which follows the arm) and
// i_writecount shows it, or it is released after the arm, a write-mode
// __fput. A truncate by path is counted at do_truncate's return. A write-mode
// open that completed before the arm and whose writes all came before the
// hash changed nothing the digest does not hold. The count is read once the
// trace is over, before the hooks detach (snapshotWriteWatch): every write
// the build could have read came before that.

// Watch hooks, by the program role the soundness check names.
const (
	watchHookVfsOpen    = "fexit/vfs_open"
	watchHookFinishOpen = "fexit/finish_open"
	watchHookTruncate   = "fexit/do_truncate"
	watchHookFput       = "fentry/__fput"
)

// WriteWatchHooks are the programs the watch needs, attached and unmissed.
func WriteWatchHooks() []string {
	return []string{watchHookVfsOpen, watchHookFinishOpen, watchHookTruncate, watchHookFput}
}

// watchHookOf maps an attached program's name to its watch role.
var watchHookOf = map[string]string{
	"fexit_vfs_open_witness":    watchHookVfsOpen,
	"fexit_finish_open_witness": watchHookFinishOpen,
	"fexit_do_truncate":         watchHookTruncate,
	"fentry___fput":             watchHookFput,
}

// watchKey is fan_watch's key: the inode number and the kernel's s_dev.
type watchKey struct {
	Ino uint64
	Dev uint32
	Pad uint32
}

// errWatchClosed: an arm after the trace ended, when the count can no longer
// be kept.
var errWatchClosed = errors.New("write watch: the trace has ended")

// noteWatchHook records, right after attachTracing or attachTracingTwin
// attached program name (which registers it last in c.counted), the program
// that carries its watch role.
func (c *Consumer) noteWatchHook(name string) {
	role, ok := watchHookOf[name]
	if !ok || len(c.counted) == 0 {
		return
	}
	if c.watchHooks == nil {
		c.watchHooks = map[string]countedProg{}
	}
	p := c.counted[len(c.counted)-1]
	c.watchHooks[role] = p
	// A hook whose skipped runs cannot be read would void every count at the
	// end, a gap on every watched read: the watch does not run there, and the
	// caller keeps its own rule, as when a hook did not attach.
	if !versionReportsRecursionMisses(c.kver) || (p.link != nil && !probeMissedFromLinkInfo()) {
		c.watchUnmeasurable = true
	}
	c.watchCapable = !c.watchUnmeasurable && len(c.watchHooks) == len(WriteWatchHooks())
}

// WriteWatchRuns reports whether the watch runs on this kernel: every hook
// attached, with misses the kernel reports. Set during Open, read-only after.
func (c *Consumer) WriteWatchRuns() bool {
	return c != nil && c.watchCapable
}

// ArmWriteWatch watches the file (dev in stat(2)'s encoding) and returns its
// write count now. armed false with no error: the watch does not run on this
// kernel (a hook did not attach), and the caller keeps its own rule. An error:
// the watch runs and this file could not be watched.
func (c *Consumer) ArmWriteWatch(dev, ino uint64) (count uint64, armed bool, err error) {
	if c == nil {
		return 0, false, nil
	}
	c.watchMu.RLock()
	defer c.watchMu.RUnlock()
	if !c.watchCapable {
		return 0, false, nil
	}
	if c.watchDone || c.coll == nil {
		return 0, false, errWatchClosed
	}
	m, on := c.coll.Maps["fan_watch"], c.coll.Maps["fan_watch_on"]
	if m == nil || on == nil {
		return 0, false, fmt.Errorf("write watch: maps not loaded")
	}
	// The fanotify handler arms while the build runs (mapCmd, #25548).
	c.mapCmd(func() { count, armed, err = c.armWriteWatch(m, on, dev, ino) })
	return count, armed, err
}

// armWriteWatch is ArmWriteWatch's map commands; it runs only inside mapCmd.
func (c *Consumer) armWriteWatch(m, on *ebpf.Map, dev, ino uint64) (uint64, bool, error) {
	if !c.watchOn.Load() {
		// Before the first entry: a hook that finds the switch off looks up
		// nothing.
		if err := on.Update(uint32(0), uint32(1), ebpf.UpdateAny); err != nil {
			return 0, false, fmt.Errorf("write watch: switch on: %w", err)
		}
		c.watchOn.Store(true)
	}
	k := watchKey{Ino: ino, Dev: kernelDev(dev)}
	var n uint64
	if m.Lookup(&k, &n) == nil {
		return n, true, nil
	}
	err := m.Update(&k, uint64(0), ebpf.UpdateNoExist)
	if err == nil {
		return 0, true, nil
	}
	if !errors.Is(err, ebpf.ErrKeyExist) {
		return 0, false, fmt.Errorf("write watch: %w", err)
	}
	if err := m.Lookup(&k, &n); err != nil {
		return 0, false, fmt.Errorf("write watch: %w", err)
	}
	return n, true, nil
}

// WriteWatchCount is the file's write count when the trace ended. ok is false
// before then, for a file never armed, and when the watch cannot vouch for
// its counts (WriteWatchHealth).
func (c *Consumer) WriteWatchCount(dev, ino uint64) (uint64, bool) {
	if c == nil {
		return 0, false
	}
	c.watchMu.RLock()
	defer c.watchMu.RUnlock()
	if !c.watchDone || !c.watchSound {
		return 0, false
	}
	n, ok := c.watchSnap[watchKey{Ino: ino, Dev: kernelDev(dev)}]
	return n, ok
}

// WriteWatchHealth says whether the watch's counts are a measurement, and if
// not, why. Meaningful once the consumer is closed.
func (c *Consumer) WriteWatchHealth() (sound bool, why string) {
	if c == nil {
		return false, "no consumer"
	}
	c.watchMu.RLock()
	defer c.watchMu.RUnlock()
	return c.watchSound, c.watchWhy
}

// snapshotWriteWatch reads every count and the hooks' health while they are
// still attached, and ends arming. release calls it first.
func (c *Consumer) snapshotWriteWatch() {
	c.watchMu.Lock()
	defer c.watchMu.Unlock()
	if c.watchDone {
		return
	}
	c.watchDone = true
	if !c.watchCapable || !c.watchOn.Load() || c.coll == nil {
		c.watchWhy = "no file was watched"
		return
	}
	attached := make(map[string]bool, len(c.watchHooks))
	misses := make(map[string]uint64, len(c.watchHooks))
	var served []string // the program behind each hook that skipped, for the log
	linkInfo := probeMissedFromLinkInfo()
	for role, p := range c.watchHooks {
		attached[role] = true
		n, err := progRecursionMisses(p.prog)
		if err != nil {
			continue
		}
		var ln uint64
		if p.link != nil {
			var ok bool
			if ln, ok = twinLinkMissed(p.link, linkInfo); !ok {
				continue
			}
		}
		misses[role] = n + ln
		if n+ln > 0 {
			served = append(served, fmt.Sprintf("%s by %s: %d recursion, %d link", role, strings.TrimPrefix(p.label, "tracing:"), n, ln))
		}
	}
	c.watchSound, c.watchWhy = writeWatchHealth(attached, misses, versionReportsRecursionMisses(c.kver))
	if !c.watchSound {
		sort.Strings(served)
		fmt.Fprintf(os.Stderr, "cilock-ebpf: write watch: %s %v (kernel preemption: %s; %s); no read of a watched file is credited its fanotify digest\n",
			c.watchWhy, served, c.kernelPreempt.Reason, mapCommandsUnpreempted(c.kernelPreempt.Preemptible))
	}
	m := c.coll.Maps["fan_watch"]
	if m == nil {
		c.watchSound, c.watchWhy = false, "fan_watch not loaded"
		return
	}
	snap := map[watchKey]uint64{}
	var err error
	c.mapCmd(func() { // every Next is a map command, made while the hooks count
		var k watchKey
		var n uint64
		it := m.Iterate()
		for it.Next(&k, &n) {
			snap[k] = n
		}
		err = it.Err()
	})
	if err != nil {
		c.watchSound, c.watchWhy = false, "fan_watch not read: "+err.Error()
		return
	}
	c.watchSnap = snap
}

// writeWatchHealth is the watch's verdict on its own hooks: sound only when
// every one attached, the kernel reports recursion misses and none skipped a
// run. A skipped run is a write the count may not hold.
func writeWatchHealth(attached map[string]bool, misses map[string]uint64, measured bool) (bool, string) {
	for _, r := range WriteWatchHooks() {
		if !attached[r] {
			return false, r + " not attached"
		}
	}
	if !measured {
		return false, "recursion_misses not reported by this kernel"
	}
	for _, r := range WriteWatchHooks() {
		n, ok := misses[r]
		if !ok {
			return false, r + " recursion_misses not read"
		}
		if n > 0 {
			return false, fmt.Sprintf("%s missed %d runs", r, n)
		}
	}
	return true, ""
}
