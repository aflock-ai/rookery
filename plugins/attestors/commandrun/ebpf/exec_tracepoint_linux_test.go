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

//go:build linux

package ebpf

import (
	"testing"

	cebpf "github.com/cilium/ebpf"
)

// Execs are recorded at tp_btf/sched_process_exec, which fires once per
// SUCCESSFUL exec in the new image's context, with argv read from the new
// mm (#12594). The syscall-entry kprobes stay only as the fallback for a
// kernel without BTF tracepoints, and they say so in the event's flags.
func TestEmbeddedObjectCarriesTheExecTracepoint(t *testing.T) {
	spec := embeddedObjectSpec(t)
	p := spec.Programs[execTracepointProgram]
	if p == nil {
		t.Fatalf("embedded object has no %s program", execTracepointProgram)
	}
	if p.Type != cebpf.Tracing || p.AttachType != cebpf.AttachTraceRawTp {
		t.Fatalf("%s is type %v attach %v; want a tp_btf program", execTracepointProgram, p.Type, p.AttachType)
	}
	if p.AttachTo != "sched_process_exec" {
		t.Fatalf("%s attaches to %q, want sched_process_exec", execTracepointProgram, p.AttachTo)
	}
	for _, name := range []string{"kprobe_execve_x64", "kprobe_execve_arm64"} {
		if spec.Programs[name] == nil {
			t.Errorf("fallback %s is gone; a kernel without BTF tracepoints would record no execs at all", name)
		}
	}
}

// exec_scratch is keyed by CPU number; a CPU past the array would count
// every exec on it as a drop.
func TestExecScratchHasASlotPerCPU(t *testing.T) {
	spec := embeddedObjectSpec(t)
	m := spec.Maps["exec_scratch"]
	if m == nil {
		t.Fatal("embedded object has no exec_scratch map")
	}
	if m.ValueSize < uint32(execveEventSize+execArgvMax) {
		t.Fatalf("exec_scratch value is %d bytes, smaller than one full exec record (%d)", m.ValueSize, execveEventSize+execArgvMax)
	}
	if err := sizeExecScratch(spec); err != nil {
		t.Fatal(err)
	}
	n, err := cebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	if int(m.MaxEntries) != n {
		t.Fatalf("exec_scratch has %d slots for %d possible CPUs", m.MaxEntries, n)
	}
}
