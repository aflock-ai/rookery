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
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// planObject is every program name Open's attach code asks the collection
// for on amd64, twins included: a fully loaded object.
func planObject() map[string]bool {
	have := map[string]bool{
		"fentry_security_file_open": true, "fentry_security_file_open_dpath": true,
		"fentry_security_file_permission": true, "tp_btf_sched_process_fork": true,
		"fentry_wake_up_new_task": true, execTracepointProgram: true, "fentry___fput": true,
		"tp_btf_sched_switch": true, rawTpSysEnterProgram: true, rawTpSysExitProgram: true,
	}
	for _, n := range WitnessPrograms() {
		have[n] = true
	}
	for _, n := range pathIdentityPrograms {
		have[n] = true
	}
	for _, n := range WriteHookPrograms() {
		have[n] = true
	}
	for _, h := range bornTaintHooks {
		have[h.prog] = true
	}
	for _, t := range bornKprobeTwins {
		have[t.prog] = true
	}
	for _, t := range tracingTwins {
		have[t.prog] = true
	}
	for _, t := range kretprobeTwins {
		have[t] = true
	}
	for _, p := range openCaptureProgramsFor("amd64") {
		have[p.fentry], have[p.fexit] = true, true
	}
	progs, _ := kprobeNamesFor("amd64")
	for _, p := range progs {
		have[p] = true
		if len(p) > len("kretprobe_") && p[:len("kretprobe_")] == "kretprobe_" {
			have[returnFexitName(p)] = true
		}
	}
	return have
}

func planInput(have map[string]bool, preempt bool, oc OpenCapture) tracingPlanInput {
	progs, syms := kprobeNamesFor("amd64")
	return tracingPlanInput{
		have:        func(n string) bool { return have[n] },
		preempt:     preempt,
		goarch:      "amd64",
		openCapture: oc,
		kprobeProgs: progs,
		kprobeSyms:  syms,
	}
}

func wantIn(t *testing.T, plan []string, in, out []string) {
	t.Helper()
	for _, n := range in {
		if !slices.Contains(plan, n) {
			t.Errorf("plan lacks %s, which Open tries first", n)
		}
	}
	for _, n := range out {
		if slices.Contains(plan, n) {
			t.Errorf("plan has %s, which Open does not try first: attached early it would run beside the program Open picks", n)
		}
	}
	seen := map[string]bool{}
	for _, n := range plan {
		if seen[n] {
			t.Errorf("plan names %s twice", n)
		}
		seen[n] = true
	}
}

// On a kernel that cannot preempt a trampoline program every hook is its
// trampoline program, so all of them attach in the first phase: the open
// capture's fentry/fexit pairs for the wrappers rank 1 hooks, and the kprobe
// loop's return fexits for every syscall rank 1 does not cover. A kretprobe
// with a kprobe session twin tries the session first, so its fexit is not
// planned, nor is the path-stash-only fentry the kprobe split uses.
func TestTracingAttachPlanTakesEachHooksFirstChoice(t *testing.T) {
	have := planObject()
	oc := OpenCapture{Rank: openCaptureFexit, Symbols: []string{"__x64_sys_openat", "__x64_sys_openat2"}}
	plan := tracingAttachPlan(planInput(have, false, oc))
	wantIn(t, plan,
		[]string{
			"fentry_security_file_open", "fentry_security_file_permission",
			"fentry_security_file_receive", "fexit_drop_nlink",
			"fexit_vfs_open_witness", "fexit_finish_open_witness",
			"fentry_security_path_rename", "fentry_security_path_link",
			"fexit_vfs_write", "tp_btf_sched_process_fork", "fentry_wake_up_new_task",
			execTracepointProgram, "fentry___fput", "tp_btf_sched_switch",
			"fentry_openat_x64", "fexit_openat_x64", "fentry_openat2_x64", "fexit_openat2_x64",
			returnFexitName("kretprobe_open_x64"), returnFexitName("kretprobe_openat_ia32"),
			returnFexitName("kretprobe_unlinkat_x64"),
		},
		[]string{
			"fentry_security_file_open_dpath", "kprobe_security_file_open",
			"fentry_open_x64", "fexit_open_x64",
			returnFexitName("kretprobe_openat_x64"), returnFexitName("kretprobe_mmap_x64"),
			"ksession_vfs_write", rawTpSysEnterProgram,
		})
}

// On a kernel that can preempt one, a hook with a loaded twin tries the twin
// first (attachBornKprobe, attachTracing), the open capture is rank 2, which
// covers the native open wrappers, and security_file_open keeps only its
// path-stash fentry beside the kprobe.
func TestTracingAttachPlanLeavesTwinFirstHooksToTheirTwins(t *testing.T) {
	have := planObject()
	plan := tracingAttachPlan(planInput(have, true, OpenCapture{Rank: openCaptureRawTp}))
	wantIn(t, plan,
		[]string{
			"fentry_security_file_open_dpath", "fexit_drop_nlink", "fentry_security_path_unlink",
			"tp_btf_sched_process_fork", "fentry_wake_up_new_task", "tp_btf_sched_switch",
			returnFexitName("kretprobe_openat_ia32"), returnFexitName("kretprobe_unlinkat_x64"),
		},
		[]string{
			"fentry_security_file_open", "fentry_security_file_permission", "fentry_security_file_receive",
			"fexit_vfs_write", "fexit_vfs_open_witness", execTracepointProgram, "fentry___fput",
			"fentry_openat_x64", "fexit_openat_x64",
			returnFexitName("kretprobe_openat_x64"), returnFexitName("kretprobe_open_x64"),
		})

	// A twin that did not load leaves its trampoline program first.
	delete(have, "ksession_vfs_write")
	delete(have, "kprobe_security_file_receive")
	plan = tracingAttachPlan(planInput(have, true, OpenCapture{Rank: openCaptureRawTp}))
	wantIn(t, plan, []string{"fexit_vfs_write", "fentry_security_file_receive"}, nil)
}

// Open skips a pruned born hook, a write hook whose function the kernel
// lacks, and any program the object does not have; so does the plan.
func TestTracingAttachPlanSkipsWhatOpenSkips(t *testing.T) {
	have := planObject()
	delete(have, "fentry_security_path_chmod")
	in := planInput(have, false, OpenCapture{Rank: openCaptureKretprobe})
	in.bornPruned = map[string]string{BornHookTruncate: "kernel BTF has no function security_path_truncate"}
	in.notInKernel = []string{"fexit_backing_file_write_iter"}
	plan := tracingAttachPlan(in)
	wantIn(t, plan,
		[]string{returnFexitName("kretprobe_openat_x64"), "fentry_security_path_rename"},
		[]string{"fentry_security_path_chmod", "fentry_security_path_truncate", "fexit_backing_file_write_iter", "fentry_openat_x64"})
}

// The open capture is predicted by the planner itself, with an attach that
// succeeds when the rank's programs loaded: rank 1 with the wrappers BTF
// has, rank 2 first where fexit can be preempted, a forced rank as forced.
func TestPredictOpenCaptureFollowsThePlanner(t *testing.T) {
	have := planObject()
	h := func(n string) bool { return have[n] }
	for _, c := range []struct {
		name     string
		forced   string
		preempt  bool
		drop     string
		wantRank int
		wantSyms []string
	}{
		{"fexit", "", false, "", openCaptureFexit, []string{"__x64_sys_openat", "__x64_sys_openat2", "__x64_sys_open", "__x64_sys_creat"}},
		{"preempt", "", true, "", openCaptureRawTp, nil},
		{"fexit program missing", "", false, "fexit_creat_x64", openCaptureRawTp, nil},
		{"preempt without raw tp", "", true, rawTpSysExitProgram, openCaptureFexit, []string{"__x64_sys_openat", "__x64_sys_openat2", "__x64_sys_open", "__x64_sys_creat"}},
		{"forced kretprobe", "3", false, "", openCaptureKretprobe, nil},
		{"forced fexit, missing", "1", false, "fentry_openat_x64", 0, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			hc := h
			if c.drop != "" {
				hc = func(n string) bool { return n != c.drop && h(n) }
			}
			got := predictOpenCapture(c.forced, "amd64", kver66, x86FuncArgs, TracingPreemption{Preemptible: c.preempt}, hc)
			if got.Rank != c.wantRank || !slices.Equal(got.Symbols, c.wantSyms) {
				t.Fatalf("got rank %d symbols %v, want rank %d symbols %v", got.Rank, got.Symbols, c.wantRank, c.wantSyms)
			}
		})
	}
}

// countLink is a link whose Close the test counts. The nil embedded
// link.Link supplies the interface's unexported method.
type countLink struct {
	link.Link
	closes *atomic.Int32
}

func (l countLink) Close() error {
	l.closes.Add(1)
	return nil
}

// The first phase attaches every planned program at once: each fake attach
// waits until all of them are in flight, so attaching one after another
// times out here. Each program keeps its own result, error included.
func TestPreattachTracingAttachesAtOnce(t *testing.T) {
	const n = 24
	progs := make([]*ebpf.Program, n)
	for i := range progs {
		progs[i] = &ebpf.Program{}
	}
	bad := progs[5]
	var inFlight atomic.Int32
	all := make(chan struct{})
	var closes atomic.Int32
	orig := attachTracingLink
	t.Cleanup(func() { attachTracingLink = orig })
	attachTracingLink = func(p *ebpf.Program) (link.Link, error) {
		if inFlight.Add(1) == n {
			close(all)
		}
		select {
		case <-all:
		case <-time.After(5 * time.Second):
			return nil, errors.New("attaches did not overlap")
		}
		if p == bad {
			return nil, errors.New("EINVAL")
		}
		return countLink{closes: &closes}, nil
	}
	got := preattachTracing(progs)
	if len(got) != n {
		t.Fatalf("got %d results, want %d", len(got), n)
	}
	for i, p := range progs {
		r := got[p]
		switch {
		case p == bad && (r.err == nil || r.err.Error() != "EINVAL" || r.l != nil):
			t.Errorf("program %d: got %v, %v; want its own EINVAL", i, r.l, r.err)
		case p != bad && (r.err != nil || r.l == nil):
			t.Errorf("program %d: got %v, %v; want a link", i, r.l, r.err)
		}
	}
}

// A program the first phase attached is served from it once, error and all;
// a program it did not attach (a fallback) is attached in line, as before.
func TestAttachTracingProgServesThePhaseOneResultOnce(t *testing.T) {
	p1, p2, p3 := &ebpf.Program{}, &ebpf.Program{}, &ebpf.Program{}
	var closes atomic.Int32
	pre := countLink{closes: &closes}
	failed := errors.New("ENOENT")
	c := &Consumer{pre: map[*ebpf.Program]tracingResult{p1: {l: pre}, p3: {err: failed}}}
	var inline []*ebpf.Program
	orig := attachTracingLink
	t.Cleanup(func() { attachTracingLink = orig })
	attachTracingLink = func(p *ebpf.Program) (link.Link, error) {
		inline = append(inline, p)
		return countLink{closes: &closes}, nil
	}
	if l, err := c.attachTracingProg(p1); err != nil || l != link.Link(pre) {
		t.Fatalf("p1: got %v, %v; want the phase-one link", l, err)
	}
	if _, err := c.attachTracingProg(p3); !errors.Is(err, failed) {
		t.Fatalf("p3: got %v, want the phase-one error", err)
	}
	if len(inline) != 0 {
		t.Fatalf("attached %d programs in line, want 0", len(inline))
	}
	if _, err := c.attachTracingProg(p2); err != nil {
		t.Fatal(err)
	}
	if _, err := c.attachTracingProg(p1); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(inline, []*ebpf.Program{p2, p1}) || c.tracingInline != 2 {
		t.Fatalf("in line: got %d programs (counted %d), want p2 then p1 again", len(inline), c.tracingInline)
	}
	if closes.Load() != 0 {
		t.Fatalf("closed %d links, want none", closes.Load())
	}
}

// What the first phase attached and Open did not take is closed before Open
// returns, and by release on an error path that returns earlier.
func TestUnusedPhaseOneLinksAreClosed(t *testing.T) {
	var closes atomic.Int32
	p1, p2, p3 := &ebpf.Program{}, &ebpf.Program{}, &ebpf.Program{}
	c := &Consumer{pre: map[*ebpf.Program]tracingResult{
		p1: {l: countLink{closes: &closes}}, p2: {l: countLink{closes: &closes}}, p3: {err: errors.New("EBUSY")},
	}}
	if _, err := c.attachTracingProg(p1); err != nil {
		t.Fatal(err)
	}
	if n := c.closeUnusedPreattached(); n != 1 || closes.Load() != 1 || c.pre != nil {
		t.Fatalf("closed %d (count %d), pre %v; want the one unused link closed and the phase cleared", closes.Load(), n, c.pre)
	}

	closes.Store(0)
	c = &Consumer{pre: map[*ebpf.Program]tracingResult{p1: {l: countLink{closes: &closes}}}}
	c.release()
	if closes.Load() != 1 || c.pre != nil {
		t.Fatalf("release closed %d phase-one links, want 1", closes.Load())
	}
}

func TestAttachCostRows(t *testing.T) {
	got := attachCostRows(48, 244*time.Millisecond+400*time.Microsecond, 5760*time.Millisecond)
	want := []string{
		"kmx-table: attach-cost: links | attach ms | close ms",
		"kmx-table: attach-cost: 48 | 244 | 5760",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	got = attachPlanRows(40, 0, 2)
	want = []string{
		"kmx-table: attach-plan: attached at once | unused, closed | attached in line",
		"kmx-table: attach-plan: 40 | 0 | 2",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// attachCostRows is the kernel-matrix table of what Open spent attaching the
// tracer's programs and Close spent detaching them (#17131).
func attachCostRows(links int, attach, closeTime time.Duration) []string {
	return []string{
		"kmx-table: attach-cost: links | attach ms | close ms",
		fmt.Sprintf("kmx-table: attach-cost: %d | %d | %d", links, attach.Milliseconds(), closeTime.Milliseconds()),
	}
}

// attachPlanRows is how well the first phase guessed Open's choices: links it
// attached, those Open did not take, and trampoline programs Open attached in
// line (a fallback, or a plan that drifted from Open's code).
func attachPlanRows(pre, unused, inline int) []string {
	return []string{
		"kmx-table: attach-plan: attached at once | unused, closed | attached in line",
		fmt.Sprintf("kmx-table: attach-plan: %d | %d | %d", pre, unused, inline),
	}
}

// TestAttachCostOnThisKernel loads the tracer and reports, per kernel, how
// long Open took to attach its programs and Close to detach them. On 6.8 the
// attach was ~113 ms a trampoline link one after another (#17131).
func TestAttachCostOnThisKernel(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	links := len(c.links)
	if c.closeLink != nil {
		links++
	}
	attach, pre, unused, inline := c.attachWall, c.preattached, c.preattachUnused, c.tracingInline
	start := time.Now()
	_ = c.Close()
	closeTime := time.Since(start)
	for _, r := range attachCostRows(links, attach, closeTime) {
		fmt.Println(r)
	}
	for _, r := range attachPlanRows(pre, unused, inline) {
		fmt.Println(r)
	}
	if attach <= 0 {
		t.Fatalf("attach phase took %v: not measured", attach)
	}
}
