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
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
)

// The born ledger: writer identity for reads the build made of files it
// created itself (design Fix 3).
//
// The question is not who closed a file last or who wrote it last; it is
// whether EVERY writer of this inode, since the inode was born, was a traced
// (lineage) task. If so the bytes a build task read back are the build's own
// derived data and the inputs behind them are already in the read set, so an
// open of them that was never hashed is not a files gap. A missed hook, an
// overflowed ledger or an unmeasurable miss count voids every verdict: the
// ledger fails closed.
//
// The kernel keeps a HASH map born[{ino, dev, gen}] -> {taint}, gen being 0
// on ext2/3/4: there FS_IOC_SETVERSION lets an outsider set the generation,
// so it cannot tell a reused inode number from the inode that had it, and
// the key is (dev, ino), which the allocator gives one live inode at a time
// (born_key_of in the C source). A lineage
// task's security_file_open of a brand-new inode (FMODE_CREATED or
// O_TMPFILE, i_size 0, i_writecount equal to this open alone) inserts it
// CLEAN. Three hooks, run for every task on the host, taint it: a write-open
// by a non-lineage task (security_file_open), a non-lineage task receiving a
// writable descriptor of it (security_file_receive: SCM_RIGHTS, pidfd_getfd)
// and a non-lineage truncate(2) by path (security_path_truncate). An outside
// holder past the end of the trace is harmless: it had to open, receive or
// truncate during the trace, or before the birth (then the birth test fails
// on the write count or the size), and a write after the last read cannot
// change what was read.
//
// An entry lives as long as its inode: an inode whose link count reaches 0
// (drop_nlink, clear_nlink, set_nlink) or that is born nameless (O_TMPFILE)
// marks its entry dead, since the allocator hands the
// freed number to the next file created, by anyone, with no write a taint
// hook sees. A dead entry answers a lineage open WriterStateAbsent until a
// lineage birth on the number brings it back.
//
// The open event carries a snapshot of the ledger at the open (WriterState);
// the verdict in userspace needs the snapshot AND the final state to be clean,
// the final state read under the open's own key (OpenatEvent.BornGen).

// bornKeyNoGen is openat_event.pad bit 16 (BORN_KEY_NOGEN): the ledger keyed
// the open's inode with gen 0.
const bornKeyNoGen = 1 << 16

// openCreated is openat_event.pad bit 17 (OPEN_CREATED): the open created the
// file.
const openCreated = 1 << 17

// WriterState values, the ledger's view of an open at security_file_open
// (openat_event.pad bits 8-15; WST_* in openat_kprobe.bpf.c).
const (
	// WriterStateNone: no security_file_open ran for the open (O_PATH, or
	// the hook is not attached).
	WriterStateNone uint8 = 0
	// WriterStateAbsent: no ledger entry for the inode: writer unknown.
	WriterStateAbsent uint8 = 1
	// WriterStateCreatedNow: this open created the inode and inserted it CLEAN.
	WriterStateCreatedNow uint8 = 2
	// WriterStateCleanAtOpen: the inode was born by the build and untainted
	// when this open ran.
	WriterStateCleanAtOpen uint8 = 3
	// WriterStateTaintedAtOpen: the inode was born by the build and already
	// tainted (or its key was reused, or the birth raced an outside writer).
	WriterStateTaintedAtOpen uint8 = 4
	// WriterStateUnsupportedFS: the filesystem is outside the allowlist
	// (ext4, xfs, tmpfs; btrfs until the key carries the subvolume); overlayfs
	// lands here in v1.
	WriterStateUnsupportedFS uint8 = 5
	// WriterStateMulti: a second security_file_open ran inside the same open
	// (a stacked filesystem opening its backing file).
	WriterStateMulti uint8 = 6
	// WriterStateNonRegular: not a regular file.
	WriterStateNonRegular uint8 = 7
	// WriterStateLedgerFull: the insert failed; counted in Overflow.
	WriterStateLedgerFull uint8 = 8
)

// The ledger's hooks, as WritersCapture.HookMisses names them. A missed run of
// any one is a missed birth or a missed taint.
const (
	BornHookOpen     = "fentry/security_file_open"
	BornHookReceive  = "fentry/security_file_receive"
	BornHookTruncate = "fentry/security_path_truncate"
	// BornHookPerm: every write path that moves bytes through a struct file
	// (write, io_uring's write ops on a registered file of a ring another
	// task passed on, splice, copy_file_range, fallocate) runs
	// security_file_permission(MAY_WRITE). BornHookFileTruncate: ftruncate
	// by descriptor, 6.2 on; before 6.2 that path runs security_path_truncate,
	// so a kernel whose BTF lacks the function satisfies the hook.
	BornHookPerm         = "fentry/security_file_permission"
	BornHookFileTruncate = "fentry/security_file_truncate"
	// BornHookIoctl: FS_IOC_SETVERSION changes i_generation, the key's third
	// field, through a read-only descriptor; the attempt taints the inode.
	// BornHookIoctlCompat is the 32-bit caller's path from 6.9; before it the
	// two share security_file_ioctl, so a kernel without it satisfies it.
	BornHookIoctl       = "fentry/security_file_ioctl"
	BornHookIoctlCompat = "fentry/security_file_ioctl_compat"
	// BornHookDropNlink, BornHookClearNlink and BornHookSetNlink mark an
	// entry dead when its inode's link count reaches 0; a missed run lets the
	// inode number come back under a clean entry.
	BornHookDropNlink  = "fexit/drop_nlink"
	BornHookClearNlink = "fexit/clear_nlink"
	BornHookSetNlink   = "fexit/set_nlink"
	// BornHookVMAccess counts process_vm_readv and process_vm_writev by a
	// build task on a task outside the build (born_stats.vm_cross). It is not
	// a ledger hook: its absence or a miss leaves the ledger's mode alone and
	// makes the memory-cross-process gap uncounted (MemoryAccessObserved).
	BornHookVMAccess = "fexit/mm_access"
)

// bornHookOrder is the order writersMode checks the hooks in, so the Reason
// names the same first failure on every run.
var bornHookOrder = []string{BornHookOpen, BornHookReceive, BornHookTruncate, BornHookPerm, BornHookFileTruncate, BornHookIoctl, BornHookIoctlCompat, BornHookDropNlink, BornHookClearNlink, BornHookSetNlink}

// bornTaintHook is a taint-only program the ledger owns (security_file_open
// is attached by Open for the path stash too), the kernel function it
// attaches to and the argument count its BPF_PROG signature assumes.
type bornTaintHook struct {
	hook, prog, target string
	nargs              int
}

var bornTaintHooks = []bornTaintHook{
	{BornHookReceive, "fentry_security_file_receive", "security_file_receive", 1},
	{BornHookTruncate, "fentry_security_path_truncate", "security_path_truncate", 1},
	{BornHookFileTruncate, "fentry_security_file_truncate", "security_file_truncate", 1},
	{BornHookIoctl, "fentry_security_file_ioctl", "security_file_ioctl", 3},
	{BornHookIoctlCompat, "fentry_security_file_ioctl_compat", "security_file_ioctl_compat", 3},
	{BornHookDropNlink, "fexit_drop_nlink", "drop_nlink", 1},
	{BornHookClearNlink, "fexit_clear_nlink", "clear_nlink", 1},
	{BornHookSetNlink, "fexit_set_nlink", "set_nlink", 2},
	{BornHookVMAccess, "fexit_mm_access", "mm_access", 2},
}

// bornKprobeTwins are the kprobe programs that replace a ledger hook's fentry
// on a kernel that can preempt a trampoline program (TracingPreemption), and
// the kernel function each attaches to. A task preempted inside a fentry
// keeps the program's per-CPU recursion count raised, so every other task on
// its CPU that reaches the hook meanwhile is skipped: a missed birth or
// taint, which turns the ledger off. A kprobe program runs with preemption
// off. The nlink hooks are fexits (they read the count the helper stored) and
// have no twin.
var bornKprobeTwins = map[string]struct{ prog, target string }{
	BornHookOpen:         {"kprobe_security_file_open", "security_file_open"},
	BornHookPerm:         {"kprobe_security_file_permission", "security_file_permission"},
	BornHookReceive:      {"kprobe_security_file_receive", "security_file_receive"},
	BornHookTruncate:     {"kprobe_security_path_truncate", "security_path_truncate"},
	BornHookFileTruncate: {"kprobe_security_file_truncate", "security_file_truncate"},
	BornHookIoctl:        {"kprobe_security_file_ioctl", "security_file_ioctl"},
	BornHookIoctlCompat:  {"kprobe_security_file_ioctl_compat", "security_file_ioctl_compat"},
}

// bornKprobeOnly are the programs only the kprobe twins use.
func bornKprobeOnly() []string {
	out := make([]string, 0, len(bornKprobeTwins))
	for _, t := range bornKprobeTwins {
		out = append(out, t.prog)
	}
	sort.Strings(out)
	return out
}

// twinGroups are the programs only a kernel that can preempt a trampoline
// program uses, in the groups a load failure drops together: the kprobe
// sessions (their kfuncs changed signature in 7.0) and the born ledger's
// kprobe split.
func twinGroups() [][]string {
	sessions := make([]string, 0, len(tracingTwins)+len(kretprobeTwins))
	for _, t := range tracingTwins {
		sessions = append(sessions, t.prog)
	}
	for _, t := range kretprobeTwins {
		sessions = append(sessions, t)
	}
	sort.Strings(sessions)
	return [][]string{sessions, bornKprobeOnly()}
}

// dropBornKprobeTwins deletes every twin program from spec: a kernel that
// cannot preempt a trampoline program keeps the trampoline hooks, and the
// twins would only cost load time (and, before task storage reached kprobe
// programs, the load itself).
func dropBornKprobeTwins(spec *ebpf.CollectionSpec) {
	for _, g := range twinGroups() {
		for _, name := range g {
			delete(spec.Programs, name)
		}
	}
}

// loadWithBornKprobeFallback loads spec; when the load fails on a twin
// program (a kernel whose kprobe programs may not use task storage, or whose
// session kfuncs differ), it drops that program's group and loads again, so
// those hooks stay trampoline programs and their misses stay counted, instead
// of the tracer failing to start.
func loadWithBornKprobeFallback(spec *ebpf.CollectionSpec, load func(*ebpf.CollectionSpec) (*ebpf.Collection, error)) (*ebpf.Collection, error) {
	for range twinGroups() {
		coll, err := load(spec)
		if err == nil {
			return coll, nil
		}
		text := verboseErr(err)
		g := twinGroupNamedIn(spec, text)
		if g == nil {
			return nil, err
		}
		fmt.Fprintf(os.Stderr, "cilock-ebpf: twin programs did not load (%s); those hooks stay trampoline programs\n", firstLine(text))
		for _, name := range g {
			delete(spec.Programs, name)
		}
	}
	return load(spec)
}

// twinGroupNamedIn is the twin group with a program in spec that the load
// error names, or nil.
func twinGroupNamedIn(spec *ebpf.CollectionSpec, text string) []string {
	for _, g := range twinGroups() {
		for _, name := range g {
			if _, ok := spec.Programs[name]; ok && strings.Contains(text, name) {
				return g
			}
		}
	}
	return nil
}

// attachBornKprobe attaches hook's kprobe twin when this kernel can preempt a
// trampoline program and the twin loaded, and returns its program; nil means
// the caller attaches the fentry.
func (c *Consumer) attachBornKprobe(coll *ebpf.Collection, hook string) *ebpf.Program {
	t, ok := bornKprobeTwins[hook]
	if !ok || !c.preempt.Preemptible {
		return nil
	}
	prog, ok := coll.Programs[t.prog]
	if !ok {
		return nil
	}
	l, err := link.Kprobe(t.target, prog, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cilock-ebpf: kprobe/%s attach failed (%s); the hook stays fentry, whose skipped runs turn the ledger off\n", t.target, verboseErr(err))
		return nil
	}
	c.links = append(c.links, l)
	if c.bornKprobes == nil {
		c.bornKprobes = map[string]link.Link{}
	}
	c.bornKprobes[hook] = l
	return prog
}

// bornHookLabel is the name WritersCapture reports hook under: the BornHook*
// name, or kprobe/<function> when its kprobe twin ran instead.
func (c *Consumer) bornHookLabel(hook string) string {
	if _, ok := c.bornKprobes[hook]; ok {
		return "kprobe/" + bornKprobeTwins[hook].target
	}
	return hook
}

// bornHookSatisfiedAbsent reports whether a hook the kernel's BTF lacks is
// covered by another: ftruncate ran security_path_truncate before 6.2 added
// security_file_truncate, and a 32-bit caller's ioctl ran security_file_ioctl
// before 6.9 added security_file_ioctl_compat; the hook each falls back to is
// required regardless.
func bornHookSatisfiedAbsent(hook, why string) bool {
	return (hook == BornHookFileTruncate || hook == BornHookIoctlCompat) && strings.HasPrefix(why, "kernel BTF has no function")
}

// bornPFIOWorker is PF_IO_WORKER's bit for a kernel: 0x00000010 from 5.12
// (include/linux/sched.h), 0x20000000 before. A #define, so not in BTF; the
// loader hands it to the program through born_cfg_map.
func bornPFIOWorker(kernelVersion uint32) uint32 {
	if kernelVersion >= kernelVersionCode(5, 12, 0) {
		return 0x10
	}
	return 0x20000000
}

func kernelVersionCode(major, minor, patch uint32) uint32 { return major<<16 | minor<<8 | patch }

// WritersCaptureMode values.
const (
	// WritersModeBornLedger: every hook attached and healthy; verdicts hold.
	WritersModeBornLedger = "born-ledger"
	// WritersModeOff: no verdict holds; Reason says why.
	WritersModeOff = "off"
)

// WritersCapture is the health and the counters of the born ledger, read
// before the programs detach (diagnostics.capture.writers).
type WritersCapture struct {
	// Mode is WritersModeBornLedger or WritersModeOff.
	Mode string
	// Reason is why Mode is off: the first failing condition.
	Reason string
	// HookMisses is each ledger hook's recursion_misses, by hook name
	// ("fentry/security_file_open", "fentry/security_file_receive",
	// "fentry/security_path_truncate"). A missed hook is a missed taint.
	HookMisses map[string]uint64
	// MissesMeasured is whether the kernel reports recursion_misses at all;
	// a zero on a kernel that does not is not a measurement.
	MissesMeasured bool
	// Overflow counts inserts the map refused (its cap); any voids the mode.
	Overflow uint64
	// Births counts births tested (inserted CLEAN, or on an existing
	// (dev, ino) key, which keeps its taint); EExist counts births whose
	// generation-keyed key already existed (a reused key, tainted); TaintOpen, TaintRecv,
	// TaintTrunc count taints by hook; RaceTaint counts births tainted by
	// the post-insert re-read; LineageMiss counts task-storage lookups that
	// failed (treated as non-lineage: no birth, a taint at most); TaintPerm
	// counts taints by a non-lineage write permission check (any write path,
	// io_uring fixed files included); TaintIoctl counts taints by an
	// FS_IOC_SETVERSION-family ioctl attempt by any task; Deaths counts
	// entries marked dead (the inode's last name went, or it was born
	// nameless).
	Births, EExist, TaintOpen, TaintRecv, TaintTrunc, RaceTaint, LineageMiss, TaintPerm, TaintIoctl, Deaths uint64
	// Received counts the regular files a build task (or a watched task whose
	// lineage could not be read) received a descriptor of: SCM_RIGHTS,
	// pidfd_getfd, seccomp addfd. Its reads through that descriptor make no
	// open, so the trace has no record of them. ReceivedCounted says the
	// loaded object counts them at all (born_stats.lineage_recv).
	Received        uint64
	ReceivedCounted bool
	// ReceiptsObserved: the receive hook ran on every receipt (attached, the
	// kernel reports its recursion misses and they are zero) and the object
	// counts receipts, so Received is a measurement. Otherwise a build task
	// may have read a file it received and nothing counted it.
	ReceiptsObserved bool
	// MemoryCrossProcess counts process_vm_readv and process_vm_writev calls
	// a build task made, and the kernel granted, on a task outside the build:
	// bytes copied to or from another address space with no open.
	// MemoryCrossCounted says the loaded object counts them at all
	// (born_stats.vm_cross).
	MemoryCrossProcess uint64
	MemoryCrossCounted bool
	// MemoryAccessObserved: the mm_access hook ran on every call (attached,
	// the kernel reports its recursion misses and they are zero) and the
	// object counts them, so MemoryCrossProcess is a measurement.
	MemoryAccessObserved bool
}

// pruneBornHooks deletes from spec each taint program whose target the kernel
// lacks or declares with another argument count (CONFIG_SECURITY=n inlines
// them away), so the collection still loads, and returns why, by hook. The
// ledger is then off: a pruned hook is a taint nobody sees.
func pruneBornHooks(spec *ebpf.CollectionSpec, funcArgs func(name string) (int, bool)) map[string]string {
	why := map[string]string{}
	for _, h := range bornTaintHooks {
		if _, ok := spec.Programs[h.prog]; !ok {
			continue
		}
		n, ok := funcArgs(h.target)
		switch {
		case !ok:
			why[h.hook] = "kernel BTF has no function " + h.target
		case n != h.nargs:
			why[h.hook] = fmt.Sprintf("kernel %s takes %d args, the program expects %d", h.target, n, h.nargs)
		default:
			continue
		}
		delete(spec.Programs, h.prog)
	}
	return why
}

// attachBornLedger keeps the ledger's maps and attaches its two taint hooks
// (best-effort: a failure turns the ledger off, never the trace). sfo is the
// attached fentry/security_file_open program, nil with sfoErr when it is not
// attached; pruned is pruneBornHooks's result.
func (c *Consumer) attachBornLedger(coll *ebpf.Collection, sfo, perm *ebpf.Program, sfoErr, permErr error, pruned map[string]string) {
	c.born, c.bornStats = coll.Maps["born"], coll.Maps["born_stats"]
	c.unreadFiles = coll.Maps["unread_files"]
	c.bornProgs = map[string]*ebpf.Program{}
	c.bornWhy = map[string]string{}
	c.bornSatisfied = map[string]bool{}
	for _, shared := range []struct {
		hook string
		prog *ebpf.Program
		err  error
	}{{BornHookOpen, sfo, sfoErr}, {BornHookPerm, perm, permErr}} {
		switch {
		case shared.prog != nil:
			c.bornProgs[shared.hook] = shared.prog
		case shared.err != nil:
			c.bornWhy[shared.hook] = verboseErr(shared.err)
		default:
			c.bornWhy[shared.hook] = "not in the loaded BPF object"
		}
	}
	for _, h := range bornTaintHooks {
		if why, ok := pruned[h.hook]; ok {
			c.bornWhy[h.hook] = why
			if bornHookSatisfiedAbsent(h.hook, why) {
				c.bornSatisfied[h.hook] = true
			}
			continue
		}
		if prog := c.attachBornKprobe(coll, h.hook); prog != nil {
			c.bornProgs[h.hook] = prog
			continue
		}
		prog, ok := coll.Programs[h.prog]
		if !ok {
			// An object built before the ledger, or CILOCK_DEV_BPF_SKIP_PROGRAMS.
			c.bornWhy[h.hook] = "not in the loaded BPF object"
			continue
		}
		l, err := c.attachTracingProg(prog)
		if err != nil {
			c.bornWhy[h.hook] = "attach: " + verboseErr(err)
			continue
		}
		c.links = append(c.links, l)
		c.bornProgs[h.hook] = prog
	}
}

// BornLedgerLoaded reports whether the loaded object carries the ledger's
// maps. Without them every verdict is off ("ledger maps absent") and the
// caller can skip the per-open lookups.
func (c *Consumer) BornLedgerLoaded() bool {
	return c != nil && c.born != nil && c.bornStats != nil
}

// WritersCapture reads the ledger's health and counters. Call before Close
// (or CloseAsync): a closed consumer reports the mode off. Every error turns
// the mode off with the error in Reason.
func (c *Consumer) WritersCapture() WritersCapture {
	off := func(reason string) WritersCapture { return WritersCapture{Mode: WritersModeOff, Reason: reason} }
	switch {
	case c == nil:
		return off("no eBPF consumer")
	case c.closing.Load():
		return off("ledger read after the consumer closed")
	case !c.BornLedgerLoaded():
		return off("ledger maps absent")
	}
	w := WritersCapture{HookMisses: map[string]uint64{}}
	detail := map[string]string{}
	for k, v := range c.bornWhy {
		detail[k] = v
	}
	attached := map[string]bool{}
	for _, h := range bornHookOrder {
		prog := c.bornProgs[h]
		if prog == nil {
			if c.bornSatisfied[h] {
				// No program can miss: the kernel has no such hook, and the
				// path it would watch runs a required one instead.
				attached[h] = true
				w.HookMisses[h] = 0
			}
			continue
		}
		attached[h] = true
		st, err := prog.Stats()
		if err != nil {
			detail[h] = "stats: " + err.Error()
			continue
		}
		n := st.RecursionMisses
		if l, ok := c.bornKprobes[h]; ok {
			// A kprobe also misses a hit while another kprobe handler runs
			// on the CPU (kprobe nmissed), which the program never sees.
			missed, _, ok := linkMissed(l, probeMissedFromLinkInfo())
			if !ok {
				detail[h] = "the kprobe's missed count is not reported by this kernel"
				continue
			}
			n += missed
		}
		w.HookMisses[h] = n
	}
	w.MissesMeasured = kernelReportsRecursionMisses()
	vmMisses, vmMeasured := c.vmAccessMisses()
	if err := c.readBornStats(&w); err != nil {
		w.Mode, w.Reason = WritersModeOff, "read born_stats: "+err.Error()
		return w
	}
	// Receipts are counted whatever the ledger's mode: without PF_IO_WORKER's
	// bit an io_uring worker counts as the build's, which counts more.
	_, recvAttached := c.bornProgs[BornHookReceive]
	recvMisses, recvMeasured := w.HookMisses[BornHookReceive]
	w.ReceiptsObserved = recvAttached && recvMeasured && w.MissesMeasured && recvMisses == 0 && w.ReceivedCounted
	w.MemoryAccessObserved = vmMeasured && w.MissesMeasured && vmMisses == 0 && w.MemoryCrossCounted
	if vmMeasured {
		w.HookMisses[BornHookVMAccess] = vmMisses
	}
	if c.bornCfgErr != "" {
		// Without PF_IO_WORKER's bit the program would take an io_uring
		// worker for a lineage task: fail closed.
		w.Mode, w.Reason = WritersModeOff, "born_cfg_map not set: "+c.bornCfgErr
		return w
	}
	w.Mode, w.Reason = writersMode(attached, c.lineageForks, w.MissesMeasured, w.HookMisses, w.Overflow)
	for _, h := range bornHookOrder {
		if d := detail[h]; d != "" && strings.HasPrefix(w.Reason, h+" ") {
			w.Reason += ": " + d
			break
		}
	}
	// Name each hook by the program that ran.
	for h := range c.bornKprobes {
		label := c.bornHookLabel(h)
		if n, ok := w.HookMisses[h]; ok {
			delete(w.HookMisses, h)
			w.HookMisses[label] = n
		}
		if strings.HasPrefix(w.Reason, h+" ") {
			w.Reason = label + strings.TrimPrefix(w.Reason, h)
		}
	}
	return w
}

// writersMode is the ledger's verdict on its own health: born-ledger only
// when every hook attached, the fork lineage the births depend on is
// propagated, the kernel reports recursion misses and every hook's is zero,
// and no insert was refused. Otherwise off, with the first failing condition.
// LineageMiss does not void it: a lost mark on a creator means no birth, and
// on a later writer a taint, both fail closed.
func writersMode(attached map[string]bool, lineage, measured bool, misses map[string]uint64, overflow uint64) (mode, reason string) {
	for _, h := range bornHookOrder {
		if !attached[h] {
			return WritersModeOff, h + " not attached"
		}
	}
	if !lineage {
		return WritersModeOff, "fentry/wake_up_new_task not attached: no fork lineage"
	}
	if !measured {
		return WritersModeOff, "recursion_misses not reported by this kernel"
	}
	for _, h := range bornHookOrder {
		n, ok := misses[h]
		if !ok {
			return WritersModeOff, h + " recursion_misses not read"
		}
		if n > 0 {
			return WritersModeOff, fmt.Sprintf("%s missed %d runs", h, n)
		}
	}
	if overflow > 0 {
		return WritersModeOff, fmt.Sprintf("born ledger full: %d inserts refused", overflow)
	}
	return WritersModeBornLedger, ""
}

// kernelReportsRecursionMisses: on a kernel whose bpf_prog_info has no
// recursion_misses (before 5.12) the count reads as a zero fill, not a zero.
// WritersCapture asks it on every BornClean, once per written file, and
// btf.LoadKernelSpec parses the whole vmlinux BTF each time (320 s of a 372 s
// traced go-prometheus build), so the kernel's answer is read once.
var kernelReportsRecursionMisses = recursionMissesOnce(btf.LoadKernelSpec)

// recursionMissesOnce answers from load's spec, loading it on the first
// question only. Unreadable BTF answers false.
func recursionMissesOnce(load func() (*btf.Spec, error)) func() bool {
	return sync.OnceValue(func() bool {
		spec, err := load()
		if err != nil {
			return false
		}
		return recursionMissesInBTF(spec)
	})
}

// recursionMissesInBTF reports whether spec's struct bpf_prog_info has a
// recursion_misses member.
func recursionMissesInBTF(spec *btf.Spec) bool {
	if spec == nil {
		return false
	}
	var info *btf.Struct
	if spec.TypeByName("bpf_prog_info", &info) != nil {
		return false
	}
	for _, m := range info.Members {
		if m.Name == "recursion_misses" {
			return true
		}
	}
	return false
}

// bornStatsFields is how many leading u64 counters of struct born_stats
// decodeBornStats reads; the C struct may carry more after them (the arm64
// fence), which are not counters.
const bornStatsFields = 11

func (c *Consumer) readBornStats(w *WritersCapture) error {
	buf := make([]byte, c.bornStats.ValueSize())
	if err := c.bornStats.Lookup(uint32(0), buf); err != nil {
		return err
	}
	return decodeBornStats(buf, w)
}

// decodeBornStats reads struct born_stats {overflow, births, eexist,
// taint_open, taint_recv, taint_trunc, race_taint, lineage_miss, taint_perm,
// taint_ioctl, deaths, fence, fenced, lineage_recv, vm_cross} into w; an
// object without lineage_recv leaves ReceivedCounted false, and one without
// vm_cross MemoryCrossCounted.
func decodeBornStats(b []byte, w *WritersCapture) error {
	if len(b) < 8*bornStatsFields {
		return fmt.Errorf("born_stats value is %d bytes, want at least %d", len(b), 8*bornStatsFields)
	}
	for i, f := range []*uint64{&w.Overflow, &w.Births, &w.EExist, &w.TaintOpen, &w.TaintRecv, &w.TaintTrunc, &w.RaceTaint, &w.LineageMiss, &w.TaintPerm, &w.TaintIoctl, &w.Deaths} {
		*f = binary.NativeEndian.Uint64(b[8*i:])
	}
	// lineage_recv follows the two fence words.
	if len(b) >= 8*(bornStatsReceivedIndex+1) {
		w.Received, w.ReceivedCounted = binary.NativeEndian.Uint64(b[8*bornStatsReceivedIndex:]), true
	}
	if len(b) >= 8*(bornStatsVMCrossIndex+1) {
		w.MemoryCrossProcess, w.MemoryCrossCounted = binary.NativeEndian.Uint64(b[8*bornStatsVMCrossIndex:]), true
	}
	return nil
}

// vmAccessMisses is the mm_access hook's recursion_misses; measured is false
// when the hook is not attached or its stats cannot be read.
func (c *Consumer) vmAccessMisses() (misses uint64, measured bool) {
	prog := c.bornProgs[BornHookVMAccess]
	if prog == nil {
		return 0, false
	}
	st, err := prog.Stats()
	if err != nil {
		return 0, false
	}
	return st.RecursionMisses, true
}

// bornStatsReceivedIndex is struct born_stats's lineage_recv, in u64 words.
const bornStatsReceivedIndex = bornStatsFields + 2

// bornStatsVMCrossIndex is struct born_stats's vm_cross, in u64 words.
const bornStatsVMCrossIndex = bornStatsReceivedIndex + 1

// bornKey is struct born_key {u64 ino; u32 dev; u32 gen} with dev in the
// kernel's s_dev encoding; dev is the stat encoding OpenatEvent.Dev carries.
func bornKey(dev, ino uint64, gen uint32) []byte {
	k := make([]byte, 16)
	binary.NativeEndian.PutUint64(k[0:], ino)
	binary.NativeEndian.PutUint32(k[8:], kernelDev(dev))
	binary.NativeEndian.PutUint32(k[12:], gen)
	return k
}

var errBornAbsent = errors.New("born ledger map absent")

// BornClean reports whether the ledger holds the inode (present) and no
// non-lineage task opened it for writing, received a writable descriptor of
// it or truncated it since its birth (clean). It reads the taint alone, not
// whether the entry is dead: a file the build read and then deleted was read
// clean, and a reuse of its number is caught at the reuser's open, whose
// snapshot is WriterStateAbsent. dev is OpenatEvent.Dev (the
// stat encoding; kernelDev converts it) and gen is OpenatEvent.BornGen, the
// generation the ledger keyed the open under (0 on ext2/3/4), never Gen. An
// error is never an answer: the caller must treat it as unproven.
func (c *Consumer) BornClean(dev, ino uint64, gen uint32) (present, clean bool, err error) {
	if c == nil || c.born == nil {
		return false, false, errBornAbsent
	}
	if c.closing.Load() {
		return false, false, errors.New("born ledger read after the consumer closed")
	}
	// A ledger that switched itself off (a hook missed runs, an insert was
	// refused, a hook is missing) vouches for nothing, whatever its map holds:
	// refuse here, so no caller can take a clean entry without the health
	// check WritersCapture makes.
	if w := c.WritersCapture(); w.Mode != WritersModeBornLedger {
		return false, false, fmt.Errorf("born ledger off: %s", w.Reason)
	}
	if ks, vs := c.born.KeySize(), c.born.ValueSize(); ks != 16 || vs < 4 {
		return false, false, fmt.Errorf("born map has key %d / value %d bytes, want 16 / at least 4", ks, vs)
	}
	val := make([]byte, c.born.ValueSize())
	if err := c.born.Lookup(bornKey(dev, ino, gen), val); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, false, nil
		}
		return false, false, err
	}
	return true, binary.NativeEndian.Uint32(val) == 0, nil
}
