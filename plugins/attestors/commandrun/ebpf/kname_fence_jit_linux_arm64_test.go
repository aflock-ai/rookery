// jade:ring merge-queue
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

//go:build linux && arm64

package ebpf

import (
	"encoding/binary"
	"strings"
	"testing"

	cebpf "github.com/cilium/ebpf"
)

// arm64 encodings of the two forms the kernel's arm64 JIT gives a 64-bit
// BPF_ADD | BPF_FETCH (arch/arm64/net/bpf_jit_comp.c): LDADDAL Xs, Xt, [Xn]
// with LSE, else an LDXR/STLXR loop that ends in DMB ISH.
const (
	a64LdaddalMask = 0xffe0fc00
	a64Ldaddal     = 0xf8e00000
	a64DmbIsh      = 0xd5033bbf
)

// TestArm64JITFencesEveryKernelNameWalk loads the embedded object and reads
// back what the JIT made of kname_fence: each security_path program must
// carry at least one fully ordered instruction per fence the object test
// counts. It is the step between "the object has a fetch-add" and "the CPU
// executes a barrier" (#14230).
func TestArm64JITFencesEveryKernelNameWalk(t *testing.T) {
	hasCaps, capEff := bpfLoadCapabilities()
	if !hasCaps {
		skipOrFailUnprivileged(t, "runner lacks CAP_SYS_ADMIN and CAP_BPF+CAP_PERFMON ("+capEff+")")
	}
	coll, err := cebpf.NewCollection(embeddedObjectSpec(t))
	if err != nil {
		t.Fatalf("load the embedded object: %s", verboseErr(err))
	}
	defer coll.Close()
	floors := knameFenceMin
	if kernelRunsBPFLoop() { // embeddedObjectSpec kept the bpf_loop copies, under the hooks' own names
		floors = map[string]int{}
		for name, want := range knameFenceMinLoop {
			floors[strings.TrimSuffix(name, knameLoopSuffix)] = want
		}
	}
	for prog, want := range floors {
		p := coll.Programs[prog]
		if p == nil {
			t.Fatalf("%s not in the object", prog)
		}
		info, err := p.Info()
		if err != nil {
			t.Fatalf("%s: info: %v", prog, err)
		}
		code, ok := info.JitedInsns()
		if !ok || len(code) == 0 {
			t.Skipf("%s: no JIT image readable (JIT off, or kptr_restrict hides it)", prog)
		}
		ldaddal, dmb := 0, 0
		for i := 0; i+4 <= len(code); i += 4 {
			w := binary.LittleEndian.Uint32(code[i:])
			switch {
			case w&a64LdaddalMask == a64Ldaddal:
				ldaddal++
			case w == a64DmbIsh:
				dmb++
			}
		}
		if ldaddal+dmb < want {
			t.Errorf("%s: %d LDADDAL + %d DMB ISH in %d bytes of JIT code, want at least %d", prog, ldaddal, dmb, len(code), want)
		}
		t.Logf("%s: %d LDADDAL, %d DMB ISH", prog, ldaddal, dmb)
	}
}
