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
	"bufio"
	"strings"
)

// tracingPreemptEnv forces the decision for tests: "1" preemptible, "0" not.
const tracingPreemptEnv = "CILOCK_TRACING_PREEMPTIBLE"

// TracingPreemption says whether the running kernel can preempt a task inside
// a BPF trampoline program (fentry, fexit) and why.
//
// The kernel runs such a program under rcu_read_lock_dont_migrate
// (__bpf_prog_enter_recur, kernel/bpf/trampoline.c), which disables migration
// and, only without CONFIG_PREEMPT_RCU, preemption. Its recursion guard is one
// per-CPU count per program (prog->active, bpf_prog_get_recursion_context in
// include/linux/bpf.h): a run that finds it raised is skipped and counted in
// recursion_misses. A task preempted inside the program keeps the count
// raised until it runs again, and it cannot leave the CPU meanwhile, so every
// other task on that CPU that reaches the same hook is skipped. That needs a
// preemption model that preempts kernel code: full, lazy (which promotes a
// pending reschedule at the next tick, sched_tick in kernel/sched/core.c) or
// RT. none and voluntary never preempt kernel code outside a cond_resched,
// and no program body has one. 7.0 removed none and voluntary on every arch
// with lazy preemption (kernel/Kconfig.preempt; sched_dynamic_mode refuses
// them), so Ubuntu 26.04's 7.0 kernel runs lazy where 24.04's 6.8 ran
// voluntary.
//
// The capture then uses mechanisms that run with preemption off: kprobes
// (trace_call_bpf, cant_sleep) and the raw syscall tracepoints, whose BPF
// handler disables preemption itself (__BPF_DECLARE_TRACE_SYSCALL,
// include/trace/bpf_probe.h).
type TracingPreemption struct {
	Preemptible bool   `json:"preemptible"`
	Reason      string `json:"reason"`
	// Mode is the preemption model the decision read: none, voluntary,
	// full, lazy or rt, or unknown. A mode read only from the config or the
	// boot line of a PREEMPT_DYNAMIC kernel is how it started, and the
	// reason says so.
	Mode string `json:"mode"`
}

// kprobeSkipsUncounted says whether a kprobe or kretprobe program the kernel
// skips goes uncounted on this kernel. Before 6.7 (no link info) trace_call_bpf
// skips one while bpf_prog_active is raised on the CPU and counts nothing. A
// bpf() map syscall raises it with only migration disabled, so on a kernel
// that preempts kernel code (or whose model is not known) another task
// scheduled on that CPU meanwhile loses every kprobe event it makes: 42-51% on
// 6.1 preempt=full under map traffic. none and voluntary never preempt that
// syscall, so the skip cannot reach another task there.
func kprobeSkipsUncounted(k TracingPreemption, linkInfo bool) bool {
	return k.Preemptible && !linkInfo
}

// decideTracingPreemption reads the decision from the kernel's config (nil
// when it could not be read), the preempt_dynamic mode the kernel reports
// ("" when unknown) and the boot command line. Anything it cannot establish
// answers preemptible: the immune mechanisms cost speed, the others cost
// counted gaps.
func decideTracingPreemption(config map[string]string, dynamicMode, cmdline string) TracingPreemption {
	if config == nil {
		return TracingPreemption{Preemptible: true, Reason: "kernel config unreadable, so a preemptible kernel is assumed", Mode: "unknown"}
	}
	on := func(k string) bool { return config["CONFIG_"+k] == "y" }
	if on("PREEMPT_RT") {
		return TracingPreemption{Preemptible: true, Reason: "CONFIG_PREEMPT_RT", Mode: "rt"}
	}
	builtIn := ""
	switch {
	case on("PREEMPT_LAZY"):
		builtIn = "lazy"
	case on("PREEMPT"):
		builtIn = "full"
	case on("PREEMPT_VOLUNTARY"):
		builtIn = "voluntary"
	case on("PREEMPT_NONE"):
		builtIn = "none"
	}
	mode, source := builtIn, "the kernel config"
	yes := func(why string) TracingPreemption {
		return TracingPreemption{Preemptible: true, Reason: why, Mode: orUnknown(mode)}
	}
	no := func(why string) TracingPreemption {
		return TracingPreemption{Preemptible: false, Reason: why, Mode: orUnknown(mode)}
	}
	if !on("PREEMPT_RCU") {
		return no("CONFIG_PREEMPT_RCU is off, so rcu_read_lock disables preemption around every program")
	}
	dynamic := on("PREEMPT_DYNAMIC")
	if dynamic {
		switch {
		case dynamicMode != "":
			mode, source = dynamicMode, "the running kernel"
		case bootPreemptMode(cmdline, on("ARCH_HAS_PREEMPT_LAZY")) != "":
			mode, source = bootPreemptMode(cmdline, on("ARCH_HAS_PREEMPT_LAZY")), "the boot command line"
		}
	}
	switch mode {
	case "full", "lazy":
		return yes("preempt=" + mode + " (" + source + ") with CONFIG_PREEMPT_RCU: a task preempted inside a fentry or fexit program makes every other task on its CPU skip it")
	case "none", "voluntary":
		if dynamic && dynamicMode == "" {
			// The boot line and the config say how the kernel started, not
			// what root has since written to sched/preempt.
			return yes("preempt=" + mode + " (" + source + ") but CONFIG_PREEMPT_DYNAMIC and the running mode unreadable, so a preemptible kernel is assumed")
		}
		return no("preempt=" + mode + " (" + source + ") never preempts kernel code inside a program")
	}
	return yes("preemption model unknown, so a preemptible kernel is assumed")
}

// capturePreemption is the decision the capture acts on: the kernel's, except
// that before 6.7 (kprobeMissesCounted false) a preemptible kernel keeps the
// trampoline hooks. There nothing counts a kprobe program's skipped runs
// (trace_call_bpf skips on bpf_prog_active without a counter), so a twin
// would trade counted gaps for unmeasured ones, while a trampoline program's
// skips are counted (recursion_misses). A decision forced by
// CILOCK_TRACING_PREEMPTIBLE stands.
func capturePreemption(k TracingPreemption, kprobeMissesCounted bool) TracingPreemption {
	if !k.Preemptible || kprobeMissesCounted || k.Reason == tracingPreemptEnv+"=1" {
		return k
	}
	return TracingPreemption{Preemptible: false, Mode: k.Mode, Reason: k.Reason + "; but before 6.7 nothing counts a " +
		"kprobe twin's skipped runs, and a trampoline program's are counted, so the trampoline hooks stay"}
}

func orUnknown(mode string) string {
	if mode == "" {
		return "unknown"
	}
	return mode
}

// bootPreemptMode is the preempt= the kernel accepted from cmdline, or "".
// sched_dynamic_mode refuses none and voluntary on a kernel built with
// CONFIG_ARCH_HAS_PREEMPT_LAZY (7.0 on), which then keeps its built-in mode.
func bootPreemptMode(cmdline string, archLazy bool) string {
	for _, f := range strings.Fields(cmdline) {
		v, ok := strings.CutPrefix(f, "preempt=")
		if !ok {
			continue
		}
		switch v {
		case "full", "lazy":
			return v
		case "none", "voluntary":
			if !archLazy {
				return v
			}
		}
	}
	return ""
}

// parseDynamicPreempt reads /sys/kernel/debug/sched/preempt, which lists the
// modes with the current one in parentheses ("full (lazy)").
func parseDynamicPreempt(s string) string {
	for _, f := range strings.Fields(s) {
		if strings.HasPrefix(f, "(") && strings.HasSuffix(f, ")") {
			return strings.Trim(f, "()")
		}
	}
	return ""
}

// parseKernelConfig reads a .config's CONFIG_X=value lines.
func parseKernelConfig(text string) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "CONFIG_") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			out[k] = v
		}
	}
	return out
}
