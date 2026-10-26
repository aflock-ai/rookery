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

package ebpf

import (
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// knameFenceMin is the fewest kname_fence atomics each security_path program
// carries: two in kname_snap (fs->seq, mount_lock), one per inlined walk step
// (in the loop body, before a dentry's name and parent), one in kname_holds. A
// rename walks twice, and its in-line loop carries the step body twice.
var knameFenceMin = map[string]int{
	"fentry_security_path_rename": 5,
	"fentry_security_path_unlink": 4,
	"fentry_security_path_rmdir":  4,
	"fentry_security_path_chmod":  4,
	"fentry_security_path_link":   4,
}

// knameFenceMinLoop is the same for the copies that walk under bpf_loop
// (name + "_bl"): the step body is one callback however many walks call it,
// so a rename has the same four as the others.
var knameFenceMinLoop = map[string]int{
	"fentry_security_path_rename" + knameLoopSuffix: 4,
	"fentry_security_path_unlink" + knameLoopSuffix: 4,
	"fentry_security_path_rmdir" + knameLoopSuffix:  4,
	"fentry_security_path_chmod" + knameLoopSuffix:  4,
	"fentry_security_path_link" + knameLoopSuffix:   4,
}

func fetchAdds(t *testing.T, obj string) map[string]int {
	t.Helper()
	f, err := os.Open(obj)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	spec, err := ebpf.LoadCollectionSpecFromReader(f)
	if err != nil {
		t.Fatalf("parse %s: %v", obj, err)
	}
	n := map[string]int{}
	for name, p := range spec.Programs {
		for _, ins := range p.Instructions {
			op := ins.OpCode
			if op.Class() == asm.StXClass && op.Mode() == asm.AtomicMode && op.AtomicOp() == asm.FetchAdd && op.Size() == asm.DWord {
				n[name]++
			}
		}
	}
	return n
}

// The source ratchet places kname_fence; this checks the committed arm64
// object (the one bpf_object_other.go embeds) still carries it as a fetching
// atomic, which the arm64 JIT emits as LDADDAL or LDXR/STLXR + DMB ISH. A
// build without -mcpu=v3 cannot emit one, and a non-fetching add (STADD on
// arm64) orders nothing (#14230). The x86 object needs no fence (TSO) and
// has none.
func TestArm64ObjectFencesEveryKernelNameWalk(t *testing.T) {
	arm := fetchAdds(t, "bpf/openat_kprobe.bpf.o")
	for _, floors := range []map[string]int{knameFenceMin, knameFenceMinLoop} {
		for prog, want := range floors {
			if got := arm[prog]; got < want {
				t.Errorf("arm64 %s: %d 64-bit atomic fetch-adds, want at least %d (kname_fence)", prog, got, want)
			}
		}
	}
	for prog, got := range fetchAdds(t, "bpf/openat_kprobe_x86.bpf.o") {
		t.Errorf("x86 %s: %d atomic fetch-adds; the x86 object is built without kname_fence's atomic", prog, got)
	}
}
