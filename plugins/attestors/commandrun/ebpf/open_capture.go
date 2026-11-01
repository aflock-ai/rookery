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
	"fmt"
	"strconv"
)

// OpenCapture is how the opens of a trace were captured, recorded in the
// attestation as diagnostics.capture.open. The matcher needs it because the
// three mechanisms lose events differently: fexit and the raw tracepoints keep
// their call state on the caller's stack, so a zero miss count there is a
// measurement; a kretprobe draws from a pool of maxactive instances shared by
// every caller of the syscall on the host, and its miss count is only as good
// as the place it was read from.
type OpenCapture struct {
	// Rank is the position in the fallback chain: 1 fentry+fexit on the
	// syscall wrappers, 2 raw_tracepoint sys_enter/sys_exit, 3 kretprobe.
	// On a kernel that can preempt a trampoline program (TracingPreemption)
	// the chain is 2, 1, 3: a task preempted inside the fexit makes every
	// other task's open on its CPU skip it.
	Rank int `json:"rank"`
	// Mechanism names the rank: "fexit", "raw_tracepoint" or "kretprobe".
	Mechanism string `json:"mechanism"`
	// Symbols are the kernel symbols (rank 1 and 3) or tracepoints (rank 2)
	// the open-family programs attached to, sorted.
	Symbols []string `json:"symbols"`
	// KretprobeSymbols are the open-family wrappers still hooked by the
	// kprobe pair beside rank 1 or 2: wrappers the fexit rank could not hook
	// because the kernel's BTF lacks them (a syscall is not gone because its
	// BTF entry is), whose misses are read the kretprobe way.
	KretprobeSymbols []string `json:"kretprobeSymbols,omitempty"`
	// MissSource is where the miss count comes from: "prog-info" (the
	// program's recursion_misses, Linux 5.12 on), "link-info" (the kprobe
	// link's missed count, 6.7 on), "tracefs" (kprobe_profile) or "none".
	MissSource string `json:"missSource"`
	// MaxActive is the kretprobe pool size, rank 3 only.
	MaxActive int `json:"maxactive,omitempty"`
	// Forced says CILOCK_OPEN_CAPTURE chose the rank: a test, not the kernel.
	Forced bool `json:"forced,omitempty"`
	// TriedAndFailed lists the better ranks that could not attach and why.
	TriedAndFailed []OpenCaptureAttempt `json:"triedAndFailed,omitempty"`
}

// OpenCaptureAttempt is one rank that was tried before the chosen one.
type OpenCaptureAttempt struct {
	Rank      int    `json:"rank"`
	Mechanism string `json:"mechanism"`
	Reason    string `json:"reason"`
}

// OpenCaptureCounters are the BPF-side counters of the fexit and raw
// tracepoint paths (open_capture_counters in openat_kprobe.bpf.c), summed over
// CPUs. None of them is a lost open: ExitNoEntry and InflightFail are exits
// that emitted without their entry's window (an openat2 then carries O_RDWR
// instead of the kernel's flags), Emitted is what reached the ring, and
// ScratchFail is the one that is also a ring drop.
type OpenCaptureCounters struct {
	ExitNoEntry  uint64
	InflightFail uint64
	Emitted      uint64
	ScratchFail  uint64
	// X32Opens are x32-tagged open syscalls of watched tasks the raw
	// tracepoint rank saw. No kernel in the test matrix has the x32 ABI, so
	// their capture through that rank is unverified and the coverage counts
	// them as unrecorded opens.
	X32Opens uint64
}

// openCaptureEnv forces one rank for tests: "1", "2" or "3". Read with
// os.Getenv like every CILOCK_* switch in this package: the Viper-only rule
// (.claude/rules/judge-api-configuration.md) governs judge-api, and the public
// rookery subtree carries no Viper.
const openCaptureEnv = "CILOCK_OPEN_CAPTURE"

// Rank numbers and their mechanism names.
const (
	openCaptureFexit     = 1
	openCaptureRawTp     = 2
	openCaptureKretprobe = 3
)

var openCaptureMechanism = map[int]string{
	openCaptureFexit:     "fexit",
	openCaptureRawTp:     "raw_tracepoint",
	openCaptureKretprobe: "kretprobe",
}

// openFamilySyscalls (probe_pairs.go) are also the syscalls whose return the
// open capture owns: a kprobe or kretprobe program on one of them is skipped
// when a better rank covers it, so two mechanisms never record the same open.

// openCaptureProg is one syscall wrapper and the fentry/fexit pair for it.
// Required wrappers decide whether rank 1 can be used at all; the others
// (open and creat, x86 only) are hooked when the kernel's BTF has them.
type openCaptureProg struct {
	sym, fentry, fexit string
	required           bool
}

// openCaptureProgramsFor is the fentry/fexit program list for one GOARCH.
func openCaptureProgramsFor(goarch string) []openCaptureProg {
	switch goarch {
	case "amd64":
		return []openCaptureProg{
			{"__x64_sys_openat", "fentry_openat_x64", "fexit_openat_x64", true},
			{"__x64_sys_openat2", "fentry_openat2_x64", "fexit_openat2_x64", true},
			{"__x64_sys_open", "fentry_open_x64", "fexit_open_x64", false},
			{"__x64_sys_creat", "fentry_creat_x64", "fexit_creat_x64", false},
		}
	case "arm64":
		return []openCaptureProg{
			{"__arm64_sys_openat", "fentry_openat_arm64", "fexit_openat_arm64", true},
			{"__arm64_sys_openat2", "fentry_openat2_arm64", "fexit_openat2_arm64", true},
		}
	}
	return nil
}

// The rank 2 programs and the tracepoints they attach to.
const (
	rawTpSysEnterProgram = "raw_tp_sys_enter_open"
	rawTpSysExitProgram  = "raw_tp_sys_exit_open"
)

// openCaptureInput is what the selector decides from. attach tries one rank
// (syms are the wrappers rank 1 should hook) and reports why it could not.
type openCaptureInput struct {
	forced   string
	goarch   string
	kver     uint32
	funcArgs func(string) (int, bool)
	attach   func(rank int, syms []string) error
	// preempt is whether the kernel can preempt a task inside a fexit
	// program. When it can, rank 2 is tried before rank 1 (unless a rank is
	// forced): a task preempted inside the fexit makes every other task's
	// open on its CPU skip the program, a counted loss, and rank 2's handler
	// runs with preemption off. Rank 1 still comes before rank 3, whose
	// host-wide instance pool loses more.
	preempt TracingPreemption
}

// trampolineMinVersion is the first kernel with BPF trampolines (fentry and
// fexit) for an arch: x86_64 5.5, arm64 6.0.
func trampolineMinVersion(goarch string) (uint32, bool) {
	switch goarch {
	case "amd64":
		return 5<<16 | 5<<8, true
	case "arm64":
		return 6 << 16, true
	}
	return 0, false
}

// versionReportsRecursionMisses says whether a kernel of this version counts
// the times a tracing or raw tracepoint program was skipped because it was
// already running on that CPU (recursion_misses in prog info, Linux 5.12 on,
// kernel commit 9ed9e9ba2337). Below it the field reads zero having measured
// nothing. born_ledger_linux.go's kernelReportsRecursionMisses asks the
// running kernel's BTF the same question; this one takes the version so the
// open capture's accounting can be tested for any kernel.
func versionReportsRecursionMisses(code uint32) bool {
	return code >= 5<<16|12<<8
}

// fexitSymbols is the wrapper list rank 1 would hook on this kernel, or the
// reason it cannot: a required wrapper absent from BTF, or present with a
// prototype other than the one (const struct pt_regs *) the programs expect.
func fexitSymbols(goarch string, kver uint32, funcArgs func(string) (int, bool)) ([]string, string) {
	progs := openCaptureProgramsFor(goarch)
	if progs == nil {
		return nil, fmt.Sprintf("no fentry/fexit programs for %s", goarch)
	}
	if need, ok := trampolineMinVersion(goarch); ok && kver != 0 && kver < need {
		return nil, fmt.Sprintf("kernel %s has no BPF trampoline on %s (needs %s)", versionString(kver), goarch, versionString(need))
	}
	syms := make([]string, 0, len(progs))
	for _, p := range progs {
		n, ok := funcArgs(p.sym)
		switch {
		case ok && n == 1:
			syms = append(syms, p.sym)
		case p.required && !ok:
			return nil, fmt.Sprintf("%s is not in the kernel's BTF", p.sym)
		case p.required:
			return nil, fmt.Sprintf("%s takes %d arguments in the kernel's BTF, not 1", p.sym, n)
		}
	}
	return syms, ""
}

func versionString(code uint32) string {
	return fmt.Sprintf("%d.%d.%d", code>>16, (code>>8)&0xff, code&0xff)
}

// planOpenCapture picks the rank. Forced, that rank or an error: a test that
// asked for a rank must see that rank, never a quiet fallback. Otherwise the
// ranks are tried in order and every failure is recorded, so the attestation
// says why the trace did not get the better mechanism.
func planOpenCapture(in openCaptureInput) (int, []OpenCaptureAttempt, error) {
	try := func(rank int) (string, error) {
		var syms []string
		if rank == openCaptureFexit {
			var why string
			if syms, why = fexitSymbols(in.goarch, in.kver, in.funcArgs); why != "" {
				return why, nil
			}
		}
		if err := in.attach(rank, syms); err != nil {
			return err.Error(), nil
		}
		return "", nil
	}
	if in.forced != "" {
		rank, err := strconv.Atoi(in.forced)
		if err != nil || openCaptureMechanism[rank] == "" {
			return 0, nil, fmt.Errorf("%s=%q: want 1 (fexit), 2 (raw_tracepoint) or 3 (kretprobe)", openCaptureEnv, in.forced)
		}
		why, err := try(rank)
		if err != nil {
			return 0, nil, err
		}
		if why != "" {
			return 0, nil, fmt.Errorf("%s=%d (%s) cannot attach: %s", openCaptureEnv, rank, openCaptureMechanism[rank], why)
		}
		return rank, nil, nil
	}
	var tried []OpenCaptureAttempt
	order := []int{openCaptureFexit, openCaptureRawTp, openCaptureKretprobe}
	if in.preempt.Preemptible {
		order = []int{openCaptureRawTp, openCaptureFexit, openCaptureKretprobe}
	}
	for _, rank := range order {
		why, err := try(rank)
		if err != nil {
			return 0, tried, err
		}
		if why == "" {
			if in.preempt.Preemptible && rank == openCaptureRawTp {
				// Recorded so the attestation says why the trace did not get
				// rank 1.
				tried = append(tried, OpenCaptureAttempt{Rank: openCaptureFexit, Mechanism: openCaptureMechanism[openCaptureFexit],
					Reason: "not tried: fexit programs can be preempted on this kernel (" + in.preempt.Reason + ")"})
			}
			return rank, tried, nil
		}
		tried = append(tried, OpenCaptureAttempt{Rank: rank, Mechanism: openCaptureMechanism[rank], Reason: why})
	}
	return 0, tried, fmt.Errorf("no open capture mechanism attached: %v", tried)
}

// openCaptureProgramNames lists the programs of one rank: rank 1's
// fentry/fexit pairs for goarch, rank 2's two raw tracepoint programs.
func openCaptureProgramNames(goarch string, rank int) []string {
	switch rank {
	case openCaptureFexit:
		progs := openCaptureProgramsFor(goarch)
		out := make([]string, 0, 2*len(progs))
		for _, p := range progs {
			out = append(out, p.fentry, p.fexit)
		}
		return out
	case openCaptureRawTp:
		return []string{rawTpSysEnterProgram, rawTpSysExitProgram}
	}
	return nil
}
