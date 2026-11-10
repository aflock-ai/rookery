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
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// Concurrent trampoline attach (#17131). On 6.1 and 6.8 creating a BPF
// trampoline waits out an RCU Tasks grace period (~100 ms; 6.10's 33f137143e65
// made it async), so attaching Open's ~48 fentry/fexit programs one after
// another cost 5.6 s on 6.8 and 244 ms when every attach ran at once (5 reps,
// f0a, c7a.metal guests). Open therefore attaches, before its decision code
// runs, every trampoline program that code will try first (tracingAttachPlan),
// all at once; the decision code then takes each result through
// attachTracingProg instead of attaching, and attaches in line only a fallback
// the plan did not include. Whatever it did not take is closed before Open
// returns (closeUnusedPreattached).
//
// The plan only includes a program the decision code tries before anything
// else for that hook, given the object, the preemption verdict and the
// predicted open capture rank. So the program attached, the messages, the
// counts and the c.links order are the ones the serial code produced. A
// planned program goes unused only after a primary fails (a kprobe twin that
// did not attach, an open capture rank that did not): it ran beside its
// fallback from the first phase until the end of Open's attach section, while
// filter_enabled is still 0 and every program returns before it emits.

// tracingResult is one link.AttachTracing outcome of the first phase.
type tracingResult struct {
	l   link.Link
	err error
}

// attachTracingLink attaches one trampoline or BTF tracepoint program. A
// variable so a test can fake the kernel.
var attachTracingLink = func(p *ebpf.Program) (link.Link, error) {
	return link.AttachTracing(link.TracingOptions{Program: p})
}

// preattachTracing attaches every program at once and returns each result.
// The set is the object's planned programs (fewer than a hundred), so it runs
// one goroutine each: bounded below that, the attaches would wait out the
// grace period once per batch.
func preattachTracing(progs []*ebpf.Program) map[*ebpf.Program]tracingResult {
	res := make([]tracingResult, len(progs))
	var wg sync.WaitGroup
	for i, p := range progs {
		wg.Go(func() {
			var l link.Link
			err := Privileged(func() (err error) {
				l, err = attachTracingLink(p)
				return err
			})
			res[i] = tracingResult{l, err}
		})
	}
	wg.Wait()
	out := make(map[*ebpf.Program]tracingResult, len(progs))
	for i, p := range progs {
		out[p] = res[i]
	}
	return out
}

// attachTracingProg is link.AttachTracing for p: the first phase's result when
// it attached p, taken once, else an attach in line.
func (c *Consumer) attachTracingProg(p *ebpf.Program) (link.Link, error) {
	if r, ok := c.pre[p]; ok {
		delete(c.pre, p)
		return r.l, r.err
	}
	c.tracingInline++
	return attachTracingLink(p)
}

// closeUnusedPreattached closes the first-phase links Open did not take and
// returns how many.
func (c *Consumer) closeUnusedPreattached() int {
	closers := c.unusedPreattached()
	closeAll(closers)
	return len(closers)
}

// unusedPreattached empties the first phase and returns the links in it.
func (c *Consumer) unusedPreattached() []io.Closer {
	var closers []io.Closer
	for _, r := range c.pre {
		if r.l != nil {
			closers = append(closers, r.l)
		}
	}
	c.pre = nil
	return closers
}

// pathIdentityPrograms are the #13423 path identity fentries, in Open's order.
var pathIdentityPrograms = []string{"fentry_security_path_rename", "fentry_security_path_unlink", "fentry_security_path_rmdir", "fentry_security_path_chmod", "fentry_security_path_link"}

// tracingPlanInput is what decides, before any attach, which trampoline
// programs Open tries first.
type tracingPlanInput struct {
	have    func(name string) bool // the program loaded
	preempt bool                   // c.preempt.Preemptible
	goarch  string
	// bornPruned and notInKernel are pruneForKernel's results.
	bornPruned  map[string]string
	notInKernel []string
	// openCapture is the rank attachOpenCapture is expected to take
	// (predictOpenCapture), with rank 1's wrappers.
	openCapture             OpenCapture
	kprobeProgs, kprobeSyms []string // archKprobeNames
}

// tracingAttachPlan names, in Open's order, the trampoline and BTF tracepoint
// programs Open tries before anything else for their hook. It mirrors Open's
// attach code; a program that code tries only after something else failed is
// left out and attached in line when needed.
func tracingAttachPlan(in tracingPlanInput) []string {
	var plan []string
	add := func(name string) {
		if name != "" && in.have(name) {
			plan = append(plan, name)
		}
	}
	// attachBornKprobe: the kprobe twin goes first.
	bornTwinFirst := func(hook string) bool {
		t, ok := bornKprobeTwins[hook]
		return ok && in.preempt && in.have(t.prog)
	}
	// attachTracing: the kprobe or session twin goes first.
	addTracing := func(name string) {
		if t, ok := tracingTwins[name]; ok && in.preempt && in.have(t.prog) {
			return
		}
		add(name)
	}

	if !bornTwinFirst(BornHookOpen) {
		add("fentry_security_file_open")
	}
	if !bornTwinFirst(BornHookPerm) {
		add("fentry_security_file_permission")
	}
	for _, h := range bornTaintHooks {
		if _, pruned := in.bornPruned[h.hook]; pruned || bornTwinFirst(h.hook) {
			continue
		}
		add(h.prog)
	}
	for _, name := range WitnessPrograms() {
		addTracing(name)
	}
	for _, name := range pathIdentityPrograms {
		add(name)
	}
	for _, name := range WriteHookPrograms() {
		if !slices.Contains(in.notInKernel, name) {
			addTracing(name)
		}
	}
	add("tp_btf_sched_process_fork")
	add("fentry_wake_up_new_task")
	addTracing(execTracepointProgram)
	addTracing("fentry___fput")
	if in.openCapture.Rank == openCaptureFexit {
		plan = append(plan, fexitOpenPrograms(in.goarch, in.openCapture.Symbols)...)
	}
	// The kprobe loop's return fexits: tried first for a kretprobe without a
	// kprobe session twin, on a syscall the open capture does not cover.
	for i, p := range in.kprobeProgs {
		if !strings.HasPrefix(p, "kretprobe_") || in.openCapture.covers(in.kprobeSyms[i]) || !in.have(p) || in.have(kretprobeTwins[p]) {
			continue
		}
		add(returnFexitName(p))
	}
	add("tp_btf_sched_switch")
	return plan
}

// fexitOpenPrograms are the programs attachFexitOpen attaches for syms, in its
// order: every fentry, then every fexit.
func fexitOpenPrograms(goarch string, syms []string) []string {
	var out []string
	for _, exit := range []bool{false, true} {
		for _, p := range openCaptureProgramsFor(goarch) {
			if !slices.Contains(syms, p.sym) {
				continue
			}
			if exit {
				out = append(out, p.fexit)
			} else {
				out = append(out, p.fentry)
			}
		}
	}
	return out
}

var errNotLoaded = errors.New("not loaded")

// predictOpenCapture runs the open capture planner with an attach that
// succeeds when the rank's programs loaded, so the prediction follows the
// planner's order exactly. Rank 0: the planner would fail.
func predictOpenCapture(forced, goarch string, kver uint32, funcArgs func(string) (int, bool), preempt TracingPreemption, have func(string) bool) OpenCapture {
	var fexitSyms []string
	rank, _, err := planOpenCapture(openCaptureInput{
		forced: forced, goarch: goarch, kver: kver, funcArgs: funcArgs, preempt: preempt,
		attach: func(rank int, syms []string) error {
			var names []string
			switch rank {
			case openCaptureFexit:
				names = fexitOpenPrograms(goarch, syms)
			case openCaptureRawTp:
				names = []string{rawTpSysEnterProgram, rawTpSysExitProgram}
			}
			for _, n := range names {
				if !have(n) {
					return errNotLoaded
				}
			}
			if rank == openCaptureFexit {
				fexitSyms = syms
			}
			return nil
		},
	})
	if err != nil {
		return OpenCapture{}
	}
	oc := OpenCapture{Rank: rank}
	if rank == openCaptureFexit {
		oc.Symbols = fexitSyms
	}
	return oc
}
