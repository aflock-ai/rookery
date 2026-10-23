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
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// kernelBTFEnv names a kernel BTF file to relocate against instead of the
// running kernel's /sys/kernel/btf/vmlinux, so a kernel this host does not
// run can be checked too.
const kernelBTFEnv = "CILOCK_EBPF_KERNEL_BTF"

// TestEmbeddedObjectRelocatesAgainstThisKernel runs the loader's CO-RE step on
// every program of the embedded object, against this kernel's BTF, with no
// privilege: the BTF is world-readable and nothing is loaded. A relocation
// that does not resolve is poisoned, and a poisoned instruction the verifier
// can reach rejects the whole collection, so the tracer does not start (the
// v4.7.0 release builds on the 7.0 buildbox, where fs_struct.seq became a
// seqlock_t). A poisoned relocation is allowed only behind an existence check
// of the same field that resolved to 0 in the same program: the verifier
// drops that branch as dead.
//
// The privileged load test skips a CO-RE mismatch because the consumer
// rebuilds against the running kernel; a rebuild from the same source gets
// the same relocation, so it cannot cover this.
func TestEmbeddedObjectRelocatesAgainstThisKernel(t *testing.T) {
	var (
		kspec *btf.Spec
		err   error
		from  = "/sys/kernel/btf/vmlinux"
	)
	if p := os.Getenv(kernelBTFEnv); p != "" {
		from = p
		kspec, err = btf.LoadSpec(p)
	} else {
		kspec, err = btf.LoadKernelSpec()
	}
	if err != nil {
		t.Skipf("no kernel BTF at %s: %v", from, err)
	}
	spec := embeddedObjectSpec(t)
	checks := map[string]bool{} // each existence check's answer, logged once
	for name, prog := range spec.Programs {
		var relos []*btf.CORERelocation
		for i := range prog.Instructions {
			if r := btf.CORERelocationMetadata(&prog.Instructions[i]); r != nil {
				relos = append(relos, r)
			}
		}
		if len(relos) == 0 {
			continue
		}
		var local btf.Builder
		fixups, err := btf.CORERelocate(relos, []*btf.Spec{kspec}, spec.ByteOrder, local.Add)
		if err != nil {
			t.Errorf("%s: CO-RE against %s: %v", name, from, err)
			continue
		}
		absent := map[string]bool{} // existence checks that resolved to 0
		for i, f := range fixups {
			if k := fixupKind(f); k == "field_exists" || k == "type_exists" {
				present := !strings.HasSuffix(f.String(), "->0")
				absent[reloTarget(relos[i])] = !present
				checks[k+" "+reloTarget(relos[i])] = present
			}
		}
		for i, f := range fixups {
			if !strings.HasSuffix(f.String(), "=poison") || absent[reloTarget(relos[i])] {
				continue
			}
			t.Errorf("%s: %s does not resolve against %s and no existence check of it guards the read", name, relos[i], from)
		}
	}
	// Which optional layouts this kernel has: a branch every check turned off
	// is a feature the tracer counts as unverified here, not an error.
	for c, present := range checks {
		t.Logf("%s: present=%v", c, present)
	}
}

// fixupKind is the relocation kind a fixup names ("byte_off", "field_exists").
func fixupKind(f btf.COREFixup) string {
	s := f.String()
	if i := strings.IndexByte(s, '='); i >= 0 {
		return s[:i]
	}
	return s
}

// reloTarget is the local type and accessor of a relocation without its kind,
// so a read and the existence check of the same field compare equal.
func reloTarget(r *btf.CORERelocation) string {
	s := r.String() // CORERelocation(kind, type[accessor], local_id=N)
	i, j := strings.Index(s, ", "), strings.LastIndex(s, ", local_id=")
	if i < 0 || j < i {
		return s
	}
	return s[i+2 : j]
}
