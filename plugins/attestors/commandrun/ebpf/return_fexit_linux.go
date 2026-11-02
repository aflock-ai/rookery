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
	"fmt"
	"os"
	"strings"

	"github.com/cilium/ebpf"
)

// Before Linux 6.7 nothing counts the runs of a kprobe or kretprobe program
// the kernel skips: trace_call_bpf (kernel/trace/bpf_trace.c) returns early
// while bpf_prog_active is raised on the CPU and touches no counter, and
// tracefs's kprobe_profile reports only the probe's own misses. Each return
// probe of the kprobe loop was then a probe-misses-unmeasured gap (28 on every
// Debian 12 trace), and the files dimension could never be complete there.
// A trampoline program's skipped runs are counted in its recursion_misses from
// 5.12, so on such a kernel each kretprobe is replaced by an fexit on the same
// syscall wrapper (fexitret_*, the object's RET_FEXIT block). The entry
// kprobes stay: before 6.7 they are listed, as before.

// returnFexitPrefix names the fexit twin of the kretprobe kretprobe_<x>.
const returnFexitPrefix = "fexitret_"

func returnFexitName(kretprobe string) string {
	return returnFexitPrefix + strings.TrimPrefix(kretprobe, "kretprobe_")
}

// returnsByFexit says whether this kernel's kprobe-loop returns attach as
// fexit: no link info to count a kretprobe's misses (before 6.7), and
// trampolines that count their own (5.12 on; arm64 has trampolines from 6.0).
// An unknown version keeps the kretprobes.
func returnsByFexit(goarch string, kver uint32, linkInfo bool) bool {
	if linkInfo || kver == 0 || !versionReportsRecursionMisses(kver) {
		return false
	}
	need, ok := trampolineMinVersion(goarch)
	return ok && kver >= need
}

// returnFexitSkips names the kretprobes with no twin: the native open family,
// whose returns the open capture's ranks own (rank 1 is already fexit, and a
// forced rank 3 must stay the kprobe pair it asked for).
func returnFexitSkips(goarch, sym string) bool {
	for _, p := range openCaptureProgramsFor(goarch) {
		if p.sym == sym {
			return true
		}
	}
	return false
}

// pruneReturnFexits deletes every fexit twin unless want, and any whose
// wrapper is not in the kernel's BTF with the one pt_regs argument the
// program takes: a tracing program that cannot find its target fails the
// whole collection load. A kretprobe whose twin is gone attaches as before.
func pruneReturnFexits(spec *ebpf.CollectionSpec, want bool, funcArgs func(string) (int, bool)) {
	for name, ps := range spec.Programs {
		if !strings.HasPrefix(name, returnFexitPrefix) {
			continue
		}
		if n, ok := funcArgs(ps.AttachTo); !want || !ok || n != 1 {
			delete(spec.Programs, name)
		}
	}
}

// loadWithReturnFexitFallback loads spec; when the error names a fexit twin,
// it drops them all and loads once more, so the returns go back to the
// kretprobes rather than the tracer failing to start.
func loadWithReturnFexitFallback(spec *ebpf.CollectionSpec, load func(*ebpf.CollectionSpec) (*ebpf.Collection, error)) (*ebpf.Collection, error) {
	coll, err := load(spec)
	if err == nil {
		return coll, nil
	}
	text := verboseErr(err)
	if !strings.Contains(text, returnFexitPrefix) {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "cilock-ebpf: the fexit syscall returns did not load (%s); they stay kretprobes\n", firstLine(text))
	for name := range spec.Programs {
		if strings.HasPrefix(name, returnFexitPrefix) {
			delete(spec.Programs, name)
		}
	}
	return load(spec)
}
