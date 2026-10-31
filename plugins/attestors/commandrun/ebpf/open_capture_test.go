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
	"errors"
	"slices"
	"strings"
	"testing"
)

// x86 BTF with every wrapper, one argument each.
func x86FuncArgs(sym string) (int, bool) {
	switch sym {
	case "__x64_sys_openat", "__x64_sys_openat2", "__x64_sys_open", "__x64_sys_creat":
		return 1, true
	}
	return 0, false
}

func arm64FuncArgs(sym string) (int, bool) {
	return 1, sym == "__arm64_sys_openat" || sym == "__arm64_sys_openat2"
}

const (
	kver66  = 6<<16 | 6<<8
	kver512 = 5<<16 | 12<<8
	kver510 = 5<<16 | 10<<8
	kver54  = 5<<16 | 4<<8
)

type attachLog struct {
	calls []int
	syms  map[int][]string
	fail  map[int]error
}

func (a *attachLog) attach(rank int, syms []string) error {
	a.calls = append(a.calls, rank)
	if a.syms == nil {
		a.syms = map[int][]string{}
	}
	a.syms[rank] = syms
	return a.fail[rank]
}

func planOK(t *testing.T, in openCaptureInput) (int, []OpenCaptureAttempt) {
	t.Helper()
	rank, tried, err := planOpenCapture(in)
	if err != nil {
		t.Fatalf("planOpenCapture: %v", err)
	}
	return rank, tried
}

func TestOpenCapturePlanPrefersFexit(t *testing.T) {
	a := &attachLog{}
	rank, tried := planOK(t, openCaptureInput{goarch: "amd64", kver: kver66, funcArgs: x86FuncArgs, attach: a.attach})
	if rank != 1 || len(tried) != 0 {
		t.Fatalf("rank %d tried %v, want 1 with nothing tried", rank, tried)
	}
	if !slices.Equal(a.calls, []int{1}) {
		t.Errorf("attach calls %v, want [1]", a.calls)
	}
	want := []string{"__x64_sys_openat", "__x64_sys_openat2", "__x64_sys_open", "__x64_sys_creat"}
	if !slices.Equal(a.syms[1], want) {
		t.Errorf("rank 1 symbols %v, want %v", a.syms[1], want)
	}
}

func TestOpenCapturePlanOptionalWrappersFollowBTF(t *testing.T) {
	a := &attachLog{}
	noOpen := func(sym string) (int, bool) {
		if sym == "__x64_sys_open" || sym == "__x64_sys_creat" {
			return 0, false
		}
		return x86FuncArgs(sym)
	}
	rank, _ := planOK(t, openCaptureInput{goarch: "amd64", kver: kver66, funcArgs: noOpen, attach: a.attach})
	if rank != 1 {
		t.Fatalf("rank %d, want 1: open and creat are optional", rank)
	}
	if want := []string{"__x64_sys_openat", "__x64_sys_openat2"}; !slices.Equal(a.syms[1], want) {
		t.Errorf("rank 1 symbols %v, want %v (open and creat hooked only when BTF has them)", a.syms[1], want)
	}
}

func TestOpenCapturePlanFallsBackWhenFexitFails(t *testing.T) {
	a := &attachLog{fail: map[int]error{1: errors.New("fexit_openat_x64: no trampoline")}}
	rank, tried := planOK(t, openCaptureInput{goarch: "amd64", kver: kver66, funcArgs: x86FuncArgs, attach: a.attach})
	if rank != 2 {
		t.Fatalf("rank %d, want 2", rank)
	}
	want := []OpenCaptureAttempt{{Rank: 1, Mechanism: "fexit", Reason: "fexit_openat_x64: no trampoline"}}
	if !slices.Equal(tried, want) {
		t.Errorf("tried %v, want %v", tried, want)
	}
	if !slices.Equal(a.calls, []int{1, 2}) {
		t.Errorf("attach calls %v, want [1 2]", a.calls)
	}
}

func TestOpenCapturePlanSkipsFexitWithoutTheWrapperInBTF(t *testing.T) {
	a := &attachLog{}
	noOpenat2 := func(sym string) (int, bool) {
		if sym == "__x64_sys_openat2" {
			return 0, false
		}
		return x86FuncArgs(sym)
	}
	rank, tried := planOK(t, openCaptureInput{goarch: "amd64", kver: kver66, funcArgs: noOpenat2, attach: a.attach})
	if rank != 2 || len(tried) != 1 || !strings.Contains(tried[0].Reason, "__x64_sys_openat2") {
		t.Fatalf("rank %d tried %v, want 2 with the missing wrapper named", rank, tried)
	}
	if !slices.Equal(a.calls, []int{2}) {
		t.Errorf("attach calls %v, want [2]: rank 1 is not tried when BTF already rules it out", a.calls)
	}

	wrongArity := func(sym string) (int, bool) {
		if sym == "__x64_sys_openat" {
			return 4, true
		}
		return x86FuncArgs(sym)
	}
	_, tried = planOK(t, openCaptureInput{goarch: "amd64", kver: kver66, funcArgs: wrongArity, attach: (&attachLog{}).attach})
	if len(tried) != 1 || !strings.Contains(tried[0].Reason, "4 arguments") {
		t.Errorf("tried %v, want the arity named", tried)
	}
}

func TestOpenCapturePlanKnowsWhichKernelsHaveTrampolines(t *testing.T) {
	for _, tc := range []struct {
		goarch string
		kver   uint32
		rank   int
	}{
		{"arm64", 5<<16 | 15<<8, 2}, // arm64 trampolines arrived in 6.0
		{"arm64", 6 << 16, 1},
		{"amd64", kver54, 2}, // x86 trampolines arrived in 5.5
		{"amd64", kver510, 1},
		{"amd64", 0, 1}, // unknown version: the attach decides
	} {
		a := &attachLog{}
		fa := x86FuncArgs
		if tc.goarch == "arm64" {
			fa = arm64FuncArgs
		}
		rank, tried := planOK(t, openCaptureInput{goarch: tc.goarch, kver: tc.kver, funcArgs: fa, attach: a.attach})
		if rank != tc.rank {
			t.Errorf("%s %s: rank %d, want %d (tried %v)", tc.goarch, versionString(tc.kver), rank, tc.rank, tried)
		}
		if tc.rank == 2 && (len(tried) != 1 || !strings.Contains(tried[0].Reason, "trampoline")) {
			t.Errorf("%s %s: tried %v, want the trampoline reason", tc.goarch, versionString(tc.kver), tried)
		}
	}
}

func TestOpenCapturePlanEndsAtKretprobe(t *testing.T) {
	a := &attachLog{fail: map[int]error{1: errors.New("one"), 2: errors.New("two")}}
	rank, tried := planOK(t, openCaptureInput{goarch: "amd64", kver: kver66, funcArgs: x86FuncArgs, attach: a.attach})
	if rank != 3 {
		t.Fatalf("rank %d, want 3", rank)
	}
	want := []OpenCaptureAttempt{{1, "fexit", "one"}, {2, "raw_tracepoint", "two"}}
	if !slices.Equal(tried, want) {
		t.Errorf("tried %v, want %v", tried, want)
	}
}

func TestOpenCapturePlanForcedRankNeverFallsBack(t *testing.T) {
	a := &attachLog{fail: map[int]error{1: errors.New("no trampoline")}}
	_, _, err := planOpenCapture(openCaptureInput{forced: "1", goarch: "amd64", kver: kver66, funcArgs: x86FuncArgs, attach: a.attach})
	if err == nil || !strings.Contains(err.Error(), "no trampoline") {
		t.Fatalf("forced rank 1 failing: err %v, want the attach reason", err)
	}
	if !slices.Equal(a.calls, []int{1}) {
		t.Errorf("attach calls %v, want [1]: no fallback", a.calls)
	}

	a = &attachLog{}
	rank, tried := planOK(t, openCaptureInput{forced: "3", goarch: "amd64", kver: kver66, funcArgs: x86FuncArgs, attach: a.attach})
	if rank != 3 || len(tried) != 0 || !slices.Equal(a.calls, []int{3}) {
		t.Errorf("forced 3: rank %d tried %v calls %v; a forced rank 3 tries nothing better", rank, tried, a.calls)
	}

	for _, bad := range []string{"9", "fexit", "0"} {
		if _, _, err := planOpenCapture(openCaptureInput{forced: bad, goarch: "amd64", funcArgs: x86FuncArgs, attach: a.attach}); err == nil {
			t.Errorf("%s=%q accepted", openCaptureEnv, bad)
		}
	}
}

func TestOpenCapturePlanUnknownArch(t *testing.T) {
	a := &attachLog{fail: map[int]error{2: errors.New("no raw tp")}}
	rank, tried := planOK(t, openCaptureInput{goarch: "riscv64", kver: kver66, funcArgs: x86FuncArgs, attach: a.attach})
	if rank != 3 || len(tried) != 2 || !strings.Contains(tried[0].Reason, "riscv64") {
		t.Errorf("rank %d tried %v", rank, tried)
	}
}

func TestOpenCaptureNamesAndVersions(t *testing.T) {
	for rank, want := range map[int]string{1: "fexit", 2: "raw_tracepoint", 3: "kretprobe"} {
		if openCaptureMechanism[rank] != want {
			t.Errorf("rank %d is %q, want %q", rank, openCaptureMechanism[rank], want)
		}
	}
	if !versionReportsRecursionMisses(kver512) || versionReportsRecursionMisses(kver510) {
		t.Error("recursion_misses is reported from 5.12")
	}
	for _, goarch := range []string{"amd64", "arm64"} {
		for _, p := range openCaptureProgramsFor(goarch) {
			if !strings.HasPrefix(p.fentry, "fentry_") || !strings.HasPrefix(p.fexit, "fexit_") {
				t.Errorf("%s: %s/%s are not an fentry/fexit pair", p.sym, p.fentry, p.fexit)
			}
			if sc := p.sym[strings.LastIndex(p.sym, "_sys_")+5:]; !openFamilySyscalls[sc] {
				t.Errorf("%s is not an open-family syscall", p.sym)
			}
		}
	}
	if openCaptureProgramsFor("riscv64") != nil {
		t.Error("riscv64 has fentry/fexit programs")
	}
}
