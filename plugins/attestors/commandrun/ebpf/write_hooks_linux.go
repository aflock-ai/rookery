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

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// writeHook is one fexit program that reports the file a write path changed
// (CILOCK_SEC_WROTE), or the fentry one of those needs, the kernel function
// it attaches to, and the argument count the program's BPF_PROG signature
// assumes: an fexit reads its return value at that index, so a kernel whose
// function takes another count must not get the program. A channel hook
// covers a path a required hook does not see the bytes or the real file of
// (truncate, reflink; the real file under a stacked filesystem); a kernel
// without it loses that channel only, and the run names it, where a missing
// required hook turns written files off. absentOK marks a channel whose
// kernel function exists only on some kernels and whose writes, where it does
// not exist, go through another hook: a kernel without the function loses
// nothing, so the hook is not applicable there (not attached, not named
// missing). Present but pruned for its arity, or failing to attach, it is
// missing like any other.
type writeHook struct {
	prog, target string
	nargs        int
	channel      bool
	absentOK     bool
}

// fentry_notify_change reports nothing itself: it decides under the inode
// lock whether a truncation moves the size, so fexit_do_truncate can tell a
// call that changed the file from one that left it as it was (a truncation
// to the size it already had). Without it fexit_do_truncate reports no
// truncation, so it is named missing like the channel it serves.
//
// Arities are those of 5.15-7.0. At 5.10 do_truncate takes 4 arguments and
// notify_change 3 (no user namespace before idmapped mounts, 5.12), so both
// truncation programs are pruned there and the run names them.
//
// The last two name the real file a stacked filesystem writes through
// (overlayfs: the upper layer's inode, where vfs_write names the overlay's):
// vfs_iter_write at every tag, backing_file_write_iter from 6.8. Before 6.8
// overlayfs writes its real file through vfs_iter_write, so a kernel without
// backing_file_write_iter misses no write.
var writeHooks = []writeHook{
	{"fexit_vfs_write", "vfs_write", 4, false, false},
	{"fexit_vfs_writev", "vfs_writev", 5, false, false},
	{"fexit_vfs_copy_file_range", "vfs_copy_file_range", 6, false, false},
	{"fexit_do_splice_direct", "do_splice_direct", 6, false, false},
	{"fexit_do_splice", "do_splice", 6, false, false},
	{"fexit_vfs_fallocate", "vfs_fallocate", 4, false, false},
	{"fexit_do_truncate", "do_truncate", 5, true, false},
	{"fentry_notify_change", "notify_change", 4, true, false},
	{"fexit_vfs_clone_file_range", "vfs_clone_file_range", 6, true, false},
	{"fexit_vfs_iter_write", "vfs_iter_write", 4, true, false},
	{"fexit_backing_file_write_iter", "backing_file_write_iter", 5, true, true},
}

// writeHookEntry is a program a write hook's return reads. call marks the
// call's own entry, which a kprobe session twin of the hook replaces.
type writeHookEntry struct {
	prog, target string
	nargs        int
	call         bool
}

// writeHookEntries are the programs a write hook's return reads: the
// fallocate fexit decides an allocation by the size the file had inside the
// filesystem's lock (file_modified, inode_newsize_ok), against the range its
// entry kept. Each is pruned when its kernel function is missing, the call's
// entry also with its hook, and attached with the hook. One that does not
// load or attach costs a lost event per allocation, never a write.
var writeHookEntries = map[string][]writeHookEntry{
	"fexit_vfs_fallocate": {
		{"fentry_vfs_fallocate", "vfs_fallocate", 4, true},
		{"fentry_falloc_lock_modified", "file_modified", 1, false},
		{"fentry_falloc_lock_newsize", "inode_newsize_ok", 2, false},
	},
}

// WriteHookPrograms names every write-path program, in a fixed order; a
// missing one is named in the run's diagnostics.
func WriteHookPrograms() []string {
	out := make([]string, len(writeHooks))
	for i, h := range writeHooks {
		out[i] = h.prog
	}
	return out
}

// RequiredWriteHookPrograms names the write-path programs files decide on:
// written files are judged by identity only when every one of them attached.
func RequiredWriteHookPrograms() []string {
	var out []string
	for _, h := range writeHooks {
		if !h.channel {
			out = append(out, h.prog)
		}
	}
	return out
}

// pruneWriteHooks deletes from spec every write-path program whose target the
// kernel lacks (no BTF, the function inlined or renamed) or whose argument
// count differs from the program's, so one missing function cannot fail the
// whole collection load. funcArgs reports a kernel function's argument count.
// It returns the absentOK channel programs pruned because the kernel has no
// such function at all: not applicable on this kernel, never missing.
func pruneWriteHooks(spec *ebpf.CollectionSpec, funcArgs func(name string) (int, bool)) (notInKernel []string) {
	for _, h := range writeHooks {
		if _, ok := spec.Programs[h.prog]; !ok {
			continue
		}
		n, ok := funcArgs(h.target)
		hookGone := !ok || n != h.nargs
		if hookGone {
			delete(spec.Programs, h.prog)
		}
		for _, e := range writeHookEntries[h.prog] {
			if en, eok := funcArgs(e.target); hookGone || !eok || en != e.nargs {
				delete(spec.Programs, e.prog)
			}
		}
		if !ok && h.channel && h.absentOK {
			notInKernel = append(notInKernel, h.prog)
		}
	}
	return notInKernel
}

// pruneForKernel is every pruning Open applies to a spec before loading it:
// the write-path hooks, the born ledger's taint hooks and the path identity
// hooks whose target this kernel lacks, and the fexit syscall returns this kernel does not use. It returns pruneBornHooks's reasons. A test that hands the
// embedded object to the kernel prunes through this too (embeddedObjectSpec),
// or it fails on every kernel that lacks a hook Open would have dropped
// (security_file_truncate before 6.2). It also returns pruneWriteHooks's
// not-applicable channel programs.
func pruneForKernel(spec *ebpf.CollectionSpec, funcArgs func(name string) (int, bool)) (notInKernel []string, born map[string]string) {
	notInKernel = pruneWriteHooks(spec, funcArgs)
	born = pruneBornHooks(spec, funcArgs)
	prunePathIdentity(spec, funcArgs)
	pruneTwins(spec, funcArgs)
	kver, _ := unameKernelVersionCode() // unreadable: 0, which keeps the kretprobes
	pruneReturnFexits(spec, returnsByFexit(runtime.GOARCH, kver, probeMissedFromLinkInfo()), funcArgs)
	return notInKernel, born
}

// kernelFuncArgs is funcArgs from the running kernel's BTF; with no kernel
// BTF every target is absent.
func kernelFuncArgs() func(string) (int, bool) {
	spec, err := btf.LoadKernelSpec()
	return func(name string) (int, bool) {
		if err != nil {
			return 0, false
		}
		var fn *btf.Func
		if spec.TypeByName(name, &fn) != nil {
			return 0, false
		}
		proto, ok := fn.Type.(*btf.FuncProto)
		if !ok {
			return 0, false
		}
		return len(proto.Params), true
	}
}
