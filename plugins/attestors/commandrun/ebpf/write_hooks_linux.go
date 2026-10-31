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
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// writeHook is one fexit program that reports the file a write path changed
// (CILOCK_SEC_WROTE), the kernel function it attaches to, and the argument
// count the program's BPF_PROG signature assumes: an fexit reads its return
// value at that index, so a kernel whose function takes another count must
// not get the program.
type writeHook struct {
	prog, target string
	nargs        int
}

var writeHooks = []writeHook{
	{"fexit_vfs_write", "vfs_write", 4},
	{"fexit_vfs_writev", "vfs_writev", 5},
	{"fexit_vfs_copy_file_range", "vfs_copy_file_range", 6},
	{"fexit_do_splice_direct", "do_splice_direct", 6},
	{"fexit_do_splice", "do_splice", 6},
}

// WriteHookPrograms names every write-path program, in a fixed order. Files
// decide what a run wrote only when every one of them attached.
func WriteHookPrograms() []string {
	out := make([]string, len(writeHooks))
	for i, h := range writeHooks {
		out[i] = h.prog
	}
	return out
}

// pruneWriteHooks deletes from spec every write-path program whose target the
// kernel lacks (no BTF, the function inlined or renamed) or whose argument
// count differs from the program's, so one missing function cannot fail the
// whole collection load. funcArgs reports a kernel function's argument count.
func pruneWriteHooks(spec *ebpf.CollectionSpec, funcArgs func(name string) (int, bool)) {
	for _, h := range writeHooks {
		if _, ok := spec.Programs[h.prog]; !ok {
			continue
		}
		if n, ok := funcArgs(h.target); !ok || n != h.nargs {
			delete(spec.Programs, h.prog)
		}
	}
}

// pruneForKernel is every pruning Open applies to a spec before loading it:
// the write-path hooks and the born ledger's taint hooks whose target this
// kernel lacks. It returns pruneBornHooks's reasons. A test that hands the
// embedded object to the kernel prunes through this too (embeddedObjectSpec),
// or it fails on every kernel that lacks a hook Open would have dropped
// (security_file_truncate before 6.2).
func pruneForKernel(spec *ebpf.CollectionSpec, funcArgs func(name string) (int, bool)) map[string]string {
	pruneWriteHooks(spec, funcArgs)
	return pruneBornHooks(spec, funcArgs)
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
