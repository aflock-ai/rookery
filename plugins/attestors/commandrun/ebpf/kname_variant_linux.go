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
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
)

// The five fentry/security_path_* hooks inline the mount-aware name walk, and
// the verifier checks that loop 64 steps over: 86,000 instructions for unlink,
// rmdir and chmod, 224,000 for rename (two walks), 30 to 90 ms apiece and the
// longest part of Open on a 7.0 kernel. bpf_loop (Linux 5.17+) runs the same
// step as a callback the verifier checks once. The object carries both copies
// of each hook, the in-line one under the hook's name and the bpf_loop one
// under name+"_bl"; a kernel loads exactly one copy of each.
// knameHooks are the hooks that come in two copies.
var knameHooks = []string{
	"fentry_security_path_rename",
	"fentry_security_path_unlink",
	"fentry_security_path_rmdir",
	"fentry_security_path_chmod",
	"fentry_security_path_link",
	// security_file_open's kprobe twin names the open by a walk too.
	"kprobe_security_file_open",
}

// envKnameLoop forces a copy for tests and diagnosis: "0" the in-line walk,
// "1" bpf_loop (the load then fails on a kernel without it).
const envKnameLoop = "CILOCK_DEV_KNAME_LOOP"

// selectKnameVariant keeps one copy of each hook in spec, under the hook's own
// name, so everything after it (attach, the pool of heavy programs, the skip
// list) sees one program per hook as before. A spec without the _bl copies
// (an older object, or one rebuilt from source) is left as it is.
//
// It returns the way back: a function that puts the in-line copies in place of
// the bpf_loop ones, reporting whether it changed anything. The choice of the
// bpf_loop copy rests on a probe, and a probe can be wrong (a backport that
// moves the helper across a version, a verifier that refuses the callback); a
// load that fails with the bpf_loop copy is retried with the in-line one
// (loadWithKnameFallback), so a wrong probe costs speed and never a hook.
func selectKnameVariant(spec *ebpf.CollectionSpec, useLoop bool) (inline func() bool) {
	type swap struct {
		name   string
		inline *ebpf.ProgramSpec
	}
	var swaps []swap
	for _, name := range knameHooks {
		loop, hasLoop := spec.Programs[name+knameLoopSuffix]
		if !hasLoop {
			continue
		}
		delete(spec.Programs, name+knameLoopSuffix)
		if useLoop {
			swaps = append(swaps, swap{name, spec.Programs[name]})
			spec.Programs[name] = loop
		}
	}
	return func() bool {
		for _, w := range swaps {
			if _, ok := spec.Programs[w.name]; ok && w.inline != nil {
				spec.Programs[w.name] = w.inline
			}
		}
		n := len(swaps)
		swaps = nil
		return n > 0
	}
}

// loadWithKnameFallback loads spec with load, and if that fails while the
// hooks use bpf_loop, says so on stderr and loads again with the in-line
// copies. The error of the second attempt is the one returned: it is the
// kernel's answer for the walk every kernel can run.
func loadWithKnameFallback(spec *ebpf.CollectionSpec, inline func() bool, load func(*ebpf.CollectionSpec) (*ebpf.Collection, error)) (*ebpf.Collection, error) {
	coll, err := load(spec)
	if err == nil || inline == nil {
		return coll, err
	}
	first := verboseErr(err)
	if !inline() {
		return coll, err
	}
	fmt.Fprintf(os.Stderr, "cilock-ebpf: the bpf_loop name walk did not load (%s); using the in-line walk\n", firstLine(first))
	return load(spec)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// kernelRunsBPFLoop reports whether the kernel has the bpf_loop helper. The
// helper came in Linux 5.17 for every program type that can call the base
// helpers, tracing programs included, but cilium/ebpf has no feature probe
// for the tracing type (it needs an attach target), so this asks for a kprobe
// program, which the helper is available to on exactly the same kernels.
// Anything short of a clear yes answers no, and the in-line walk loads on
// every kernel that loads the hooks at all, so a probe that cannot run (no
// privilege to try) costs speed and never a hook.
func kernelRunsBPFLoop() bool {
	switch os.Getenv(envKnameLoop) {
	case "0":
		return false
	case "1":
		return true
	}
	err := features.HaveProgramHelper(ebpf.Kprobe, asm.FnLoop)
	return err == nil
}
