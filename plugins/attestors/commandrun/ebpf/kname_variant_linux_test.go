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
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// The four security_path hooks come in two copies in the object, and a kernel
// loads exactly one copy of each: the bpf_loop one where the kernel can run
// bpf_loop (Linux 5.17+), the in-line one everywhere else.

func hookSpec(withLoopCopies bool) *cebpf.CollectionSpec {
	spec := &cebpf.CollectionSpec{Programs: map[string]*cebpf.ProgramSpec{
		"kprobe_something_else": {Name: "other"},
	}}
	for _, h := range knameHooks {
		spec.Programs[h] = &cebpf.ProgramSpec{Name: "inline:" + h}
		if withLoopCopies {
			spec.Programs[h+knameLoopSuffix] = &cebpf.ProgramSpec{Name: "loop:" + h}
		}
	}
	return spec
}

func programNames(spec *cebpf.CollectionSpec) []string {
	n := make([]string, 0, len(spec.Programs))
	for name := range spec.Programs {
		n = append(n, name)
	}
	sort.Strings(n)
	return n
}

func TestSelectKnameVariantKeepsOneCopyOfEveryHookUnderItsOwnName(t *testing.T) {
	for _, useLoop := range []bool{false, true} {
		spec := hookSpec(true)
		selectKnameVariant(spec, useLoop)
		if got, want := len(spec.Programs), len(knameHooks)+1; got != want {
			t.Fatalf("useLoop=%v: %d programs left %v, want %d", useLoop, got, programNames(spec), want)
		}
		want := "inline:"
		if useLoop {
			want = "loop:"
		}
		for _, h := range knameHooks {
			p := spec.Programs[h]
			if p == nil || p.Name != want+h {
				t.Errorf("useLoop=%v: %s is %v, want the %q copy", useLoop, h, p, want)
			}
			if spec.Programs[h+knameLoopSuffix] != nil {
				t.Errorf("useLoop=%v: %s%s is still in the spec", useLoop, h, knameLoopSuffix)
			}
		}
		if spec.Programs["kprobe_something_else"] == nil {
			t.Errorf("useLoop=%v: an unrelated program was removed", useLoop)
		}
	}
}

// An object without the copies (an older one, or one rebuilt from source on
// the host) keeps its hooks: choosing the bpf_loop walk must never remove a
// hook it has no replacement for.
func TestSelectKnameVariantLeavesAnObjectWithoutLoopCopiesAlone(t *testing.T) {
	for _, useLoop := range []bool{false, true} {
		spec := hookSpec(false)
		selectKnameVariant(spec, useLoop)
		for _, h := range knameHooks {
			if p := spec.Programs[h]; p == nil || p.Name != "inline:"+h {
				t.Errorf("useLoop=%v: %s changed or went missing: %v", useLoop, h, p)
			}
		}
	}
}

func TestKnameLoopCanBeForcedForDiagnosis(t *testing.T) {
	t.Setenv(envKnameLoop, "0")
	if kernelRunsBPFLoop() {
		t.Error("CILOCK_DEV_KNAME_LOOP=0 still chose bpf_loop")
	}
	t.Setenv(envKnameLoop, "1")
	if !kernelRunsBPFLoop() {
		t.Error("CILOCK_DEV_KNAME_LOOP=1 did not choose bpf_loop")
	}
}

// What this kernel really supports, whatever the override says: bpf_loop
// arrived in Linux 5.17.
func kernelReallyHasBPFLoop() bool {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return false
	}
	var major, minor int
	if _, err := fmt.Sscanf(unix.ByteSliceToString(u.Release[:]), "%d.%d", &major, &minor); err != nil {
		return false
	}
	return major > 5 || (major == 5 && minor >= 17)
}

// The probe agrees with the kernel's version: a kernel from 5.17 on picks the
// bpf_loop copy by itself (this was once always "no", because the probe asked
// for a program type cilium/ebpf has no probe for, and every kernel quietly
// ran the in-line walk), an older one the in-line copy.
func TestTheProbeChoosesBPFLoopOnKernelsThatHaveIt(t *testing.T) {
	requireBPF(t)
	t.Setenv(envKnameLoop, "")
	if got, want := kernelRunsBPFLoop(), kernelReallyHasBPFLoop(); got != want {
		t.Fatalf("kernelRunsBPFLoop() = %v on a kernel where bpf_loop is %v", got, want)
	}
}

// The committed object loads through the verifier with either copy of the
// hooks wherever the kernel can run it: the in-line copy on every kernel (the
// 5.15 floor), the bpf_loop copy where the probe says it can.
func TestEachKnameVariantLoadsWhereTheKernelCanRunIt(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	// Both loaders: the plain one, and the parallel one Open uses (it shards
	// the four path hooks by name, which both copies keep).
	loaders := map[string]func(*cebpf.CollectionSpec) (*cebpf.Collection, error){
		"plain": cebpf.NewCollection,
		"parallel": func(s *cebpf.CollectionSpec) (*cebpf.Collection, error) {
			return newCollectionParallel(s, startLoadPrefetch())
		},
	}
	for _, useLoop := range []bool{false, true} {
		if useLoop && !kernelReallyHasBPFLoop() {
			t.Logf("this kernel cannot run bpf_loop; the in-line copy is the one it loads")
			continue
		}
		for lname, load := range loaders {
			spec := embeddedObjectSpecBothVariants(t)
			selectKnameVariant(spec, useLoop)
			pruneForKernel(spec, kernelFuncArgs())
			coll, err := load(spec)
			if fail, reason := embeddedLoadVerdict(err, hasCaps); fail {
				t.Fatalf("useLoop=%v loader=%s: the verifier rejected the object (%s): %s", useLoop, lname, capEff, verboseErr(err))
			} else if reason != "" {
				skipOrFailUnprivileged(t, reason)
			}
			for _, h := range knameHooks {
				if coll.Programs[h] == nil {
					t.Errorf("useLoop=%v loader=%s: hook %s is not in the loaded collection", useLoop, lname, h)
				}
			}
			coll.Close()
		}
	}
}

// Choosing the bpf_loop copy never costs a hook: Open attaches as many
// security_path hooks with the kernel's own choice as with the in-line walk,
// which is what a kernel without bpf_loop runs. (The 4-or-0 check alone would
// pass a kernel that quietly lost all four.)
func TestOpenAttachesNoFewerPathHooksThanTheInlineWalk(t *testing.T) {
	t.Setenv(envKnameLoop, "0")
	inline := openForTest(t)
	want := inline.PathIdentityHooks()
	_ = inline.Close()

	t.Setenv(envKnameLoop, "")
	own := openForTest(t)
	defer own.Close()
	if got := own.PathIdentityHooks(); got != want {
		t.Fatalf("with the kernel's own choice %d path identity hooks attached, the in-line walk gets %d", got, want)
	}
}

func hookNames(spec *cebpf.CollectionSpec) map[string]string {
	m := map[string]string{}
	for _, h := range knameHooks {
		if p := spec.Programs[h]; p != nil {
			m[h] = p.Name
		}
	}
	return m
}

// A probe can be wrong, so choosing the bpf_loop copy keeps the way back.
func TestSelectKnameVariantKeepsTheWayBackToTheInlineCopies(t *testing.T) {
	spec := hookSpec(true)
	inline := selectKnameVariant(spec, true)
	for h, name := range hookNames(spec) {
		if name != "loop:"+h {
			t.Fatalf("%s is %q before the way back, want the bpf_loop copy", h, name)
		}
	}
	if !inline() {
		t.Fatal("the way back reported no change")
	}
	for h, name := range hookNames(spec) {
		if name != "inline:"+h {
			t.Errorf("%s is %q after the way back, want the in-line copy", h, name)
		}
	}
	if inline() {
		t.Error("the way back reported a change twice")
	}
	if selectKnameVariant(hookSpec(true), false)() {
		t.Error("with the in-line copies already chosen there is nothing to go back to")
	}
}

func loadFailingOnLoopCopies(calls *[]map[string]string) func(*cebpf.CollectionSpec) (*cebpf.Collection, error) {
	return func(spec *cebpf.CollectionSpec) (*cebpf.Collection, error) {
		*calls = append(*calls, hookNames(spec))
		for _, p := range spec.Programs {
			if strings.HasPrefix(p.Name, "loop:") {
				return nil, errors.New("verifier: callback not allowed\nsecond line")
			}
		}
		return &cebpf.Collection{}, nil
	}
}

// A kernel whose bpf_loop copy does not load gets the in-line hooks, not an
// error and not fewer hooks: a wrong probe costs speed only.
func TestAFailedLoopLoadIsRetriedWithTheInlineCopies(t *testing.T) {
	spec := hookSpec(true)
	inline := selectKnameVariant(spec, true)
	var calls []map[string]string
	coll, err := loadWithKnameFallback(spec, inline, loadFailingOnLoopCopies(&calls))
	if err != nil || coll == nil {
		t.Fatalf("the load failed even with the in-line copies to fall back to: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("%d loads, want the bpf_loop one and the in-line retry", len(calls))
	}
	for h, name := range calls[1] {
		if name != "inline:"+h {
			t.Errorf("retry loaded %s as %q, want the in-line copy", h, name)
		}
	}
	if len(calls[1]) != len(knameHooks) {
		t.Errorf("retry has %d of the %d hooks", len(calls[1]), len(knameHooks))
	}
}

// With the in-line copies already chosen a failed load is the kernel's answer;
// there is nothing cheaper to try, and the error is not swallowed.
func TestAFailedInlineLoadIsNotRetried(t *testing.T) {
	spec := hookSpec(true)
	inline := selectKnameVariant(spec, false)
	boom := errors.New("kernel lacks fentry")
	loads := 0
	_, err := loadWithKnameFallback(spec, inline, func(*cebpf.CollectionSpec) (*cebpf.Collection, error) {
		loads++
		return nil, boom
	})
	if !errors.Is(err, boom) || loads != 1 {
		t.Fatalf("err=%v loads=%d, want the kernel's error after one load", err, loads)
	}
}

// If the in-line copies fail too, that error (the one every kernel gets) is
// what the caller sees.
func TestWhenBothLoadsFailTheInlineErrorIsReturned(t *testing.T) {
	spec := hookSpec(true)
	inline := selectKnameVariant(spec, true)
	n := 0
	_, err := loadWithKnameFallback(spec, inline, func(*cebpf.CollectionSpec) (*cebpf.Collection, error) {
		n++
		return nil, fmt.Errorf("load %d failed", n)
	})
	if err == nil || err.Error() != "load 2 failed" {
		t.Fatalf("err = %v, want the second load's", err)
	}
}
