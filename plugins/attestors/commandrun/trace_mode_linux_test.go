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

package commandrun

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

func TestSelectTraceMode_ExplicitPtrace(t *testing.T) {
	t.Setenv(EnvVarTraceMode, "ptrace")
	mode, err := selectTraceMode()
	if err != nil {
		t.Fatalf("expected ptrace mode to succeed, got: %v", err)
	}
	if mode != traceModePtrace {
		t.Fatalf("expected traceModePtrace, got %v", mode)
	}
}

func TestSelectTraceMode_DefaultFallsBackToPtrace_WhenCapsAbsent(t *testing.T) {
	// Phase 2 of #234: default / auto now falls back to ptrace
	// silently when eBPF is unavailable, instead of hard-failing.
	// Closes the long-pending task #79.
	t.Setenv(EnvVarTraceMode, "")

	// Skip if running as root or with CAP_BPF (eBPF would succeed,
	// invalidating the test premise — we'd get traceModeEBPF, not
	// the fallback path).
	if probeEBPFAvailable().available {
		t.Skip("eBPF available in this environment; fallback test requires unprivileged env")
	}

	mode, err := selectTraceMode()
	if err != nil {
		t.Fatalf("expected default mode to silently fall back to ptrace, got error: %v", err)
	}
	if mode != traceModePtrace {
		t.Fatalf("expected default mode to fall back to traceModePtrace, got %v", mode)
	}
}

func TestSelectTraceMode_ExplicitEbpf_FailsLoudly(t *testing.T) {
	t.Setenv(EnvVarTraceMode, "ebpf")
	if probeEBPFAvailable().available {
		t.Skip("eBPF available; can't test failure path")
	}
	_, err := selectTraceMode()
	if err == nil {
		t.Fatal("expected explicit ebpf request to fail without caps")
	}
	if !strings.Contains(err.Error(), "eBPF tracing is unavailable") {
		t.Errorf("error message doesn't match: %v", err)
	}
}

func TestSelectTraceMode_UnknownValue(t *testing.T) {
	t.Setenv(EnvVarTraceMode, "fanotify-xyz")
	_, err := selectTraceMode()
	if err == nil {
		t.Fatal("expected unknown mode to error")
	}
	if !strings.Contains(err.Error(), "not recognized") {
		t.Errorf("unexpected error: %v", err)
	}
}

// seccomp-notify is a cache-key recorder, not a command-run tracer. Naming it
// as the tracer backend is refused with a pointer to --test-cache, in every
// spelling, so a case variant or padding cannot slip past into the generic
// "not recognized" path or, worse, a future alias.
func TestSelectTraceMode_RefusesSeccompNotify(t *testing.T) {
	for _, v := range []string{"seccomp-notify", "SECCOMP-NOTIFY", " seccomp-notify ", "Seccomp-Notify"} {
		t.Run(v, func(t *testing.T) {
			t.Setenv(EnvVarTraceMode, v)
			_, err := selectTraceMode()
			if err == nil {
				t.Fatal("seccomp-notify must not select a command-run tracer")
			}
			if !strings.Contains(err.Error(), "not a command-run tracer: use --test-cache") {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

// TestErrorMessageHumanReadable does a smoke check that the error
// message is actually formatted for humans — no raw structs, has
// numbered remediation steps, mentions the env-var fallback.
func TestErrorMessageHumanReadable(t *testing.T) {
	probe := ebpfProbeResult{
		bpfSyscallExists: true,
		mapCreateError:   "operation not permitted",
		capEffective:     "0000000000000000",
		euid:             1001,
	}
	err := ebpfUnavailableError(probe)
	msg := err.Error()
	if !strings.HasPrefix(msg, "eBPF tracing is unavailable") {
		t.Errorf("message should start with the headline; got: %.80s...", msg)
	}
	if !strings.Contains(msg, "  [1]") || !strings.Contains(msg, "  [5]") {
		t.Errorf("message should have numbered remediation steps")
	}
	if !strings.Contains(msg, "capEff=0000000000000000") {
		t.Errorf("message should surface the capEff value for diagnosis")
	}
	if !strings.Contains(msg, "euid=1001") {
		t.Errorf("message should surface the euid")
	}
	// cilock-action runs cilock in-process as the runner user, with no
	// setcap and no sudo (subtrees/cilock-action), so the remediation must
	// not tell the operator it will grant the capabilities for them.
	if strings.Contains(msg, "attempts this automatically") || !strings.Contains(msg, "cilock-action does not do this") {
		t.Errorf("message must not claim cilock-action grants the capabilities; got:\n%s", msg)
	}
}

func TestLogTraceModeStartup_DoesntPanic(t *testing.T) {
	// Just check the function runs without panicking. Output goes to
	// stderr which we can't easily intercept here without redirecting.
	logTraceModeStartup(traceModeEBPF, "")
	logTraceModeStartup(traceModePtrace, "ptrace")
	logTraceModeStartup(traceModePtrace, "")
	_ = os.Stderr
}

// RHEL and Rocky 8 (4.18) pass the eBPF probe (bpf(2), a hash map and a kprobe
// load all work), but the tracer's own programs need a task_storage map, which
// arrived in 5.11, so starting it fails with "map task_storage: map create:
// invalid argument". In auto mode that refused every root run on Rocky 8; the
// operator asked for any backend, so the run must fall back to ptrace before
// the child starts. An explicit eBPF request still fails loudly.
func TestPreStartFallsBackToPtraceWhenEBPFCannotStart(t *testing.T) {
	prevProbe, prevStart := ebpfProbe, ebpfConsumerStart
	ebpfProbe = func() ebpfProbeResult { return ebpfProbeResult{available: true, bpfSyscallExists: true} }
	ebpfConsumerStart = func() (*ebpf.Consumer, error) {
		return nil, errors.New("instantiate BPF: map task_storage: map create: invalid argument")
	}
	t.Cleanup(func() { ebpfProbe, ebpfConsumerStart = prevProbe, prevStart })

	for _, requested := range []string{"", "auto"} {
		t.Run("auto="+requested, func(t *testing.T) {
			t.Setenv(EnvVarTraceMode, requested)
			r := &CommandRun{}
			c := exec.Command("true")
			if err := r.preStartTracingSetup(c); err != nil {
				t.Fatalf("auto mode refused the run instead of falling back: %v", err)
			}
			if r.resolvedTraceBackend != traceModePtrace.String() {
				t.Fatalf("backend = %q, want %q", r.resolvedTraceBackend, traceModePtrace.String())
			}
			if c.SysProcAttr == nil || !c.SysProcAttr.Ptrace {
				t.Fatal("the child is not configured for ptrace")
			}
			if r.ebpfConsumer != nil {
				t.Fatal("a consumer is kept after the fallback")
			}
		})
	}
	t.Run("explicit ebpf", func(t *testing.T) {
		t.Setenv(EnvVarTraceMode, "ebpf")
		r := &CommandRun{}
		if err := r.preStartTracingSetup(exec.Command("true")); err == nil || !strings.Contains(err.Error(), "task_storage") {
			t.Fatalf("explicit eBPF must fail loudly with the cause, got %v", err)
		}
	})
}

// The recorded reason names why the backend that ran was chosen: an explicit
// request, or the probe failure an auto run fell back on.
func TestSelectTraceModeSaysWhy(t *testing.T) {
	prev := ebpfProbe
	t.Cleanup(func() { ebpfProbe = prev })
	ebpfProbe = func() ebpfProbeResult {
		return ebpfProbeResult{bpfSyscallExists: true, progLoadError: "operation not permitted"}
	}

	t.Setenv(EnvVarTraceMode, "ptrace")
	if mode, why, err := selectTraceModeWithReason(); err != nil || mode != traceModePtrace || why != "requested" {
		t.Errorf("ptrace request = %v, %q, %v", mode, why, err)
	}
	t.Setenv(EnvVarTraceMode, "")
	mode, why, err := selectTraceModeWithReason()
	if err != nil || mode != traceModePtrace || why != "auto; eBPF unavailable: BPF_PROG_LOAD failed: operation not permitted" {
		t.Errorf("auto fallback = %v, %q, %v", mode, why, err)
	}
	if traceModeRequested() != "auto" {
		t.Errorf("unset request reads %q", traceModeRequested())
	}
	t.Setenv(EnvVarTraceMode, "ebpf --token=x")
	if traceModeRequested() != "invalid" {
		t.Errorf("an unrecognised request reads %q, not invalid", traceModeRequested())
	}
	ebpfProbe = func() ebpfProbeResult { return ebpfProbeResult{available: true} }
	t.Setenv(EnvVarTraceMode, "auto")
	if mode, why, err := selectTraceModeWithReason(); err != nil || mode != traceModeEBPF || why != "auto; eBPF probe passed" {
		t.Errorf("auto eBPF = %v, %q, %v", mode, why, err)
	}
}

// The probe's BPF_PROG_LOAD attr carries its program's and license's
// addresses as integers, which the runtime does not update when it copies a
// goroutine's stack. They must point at memory that never moves, or a stack
// grown or shrunk between building the attr and the bpf call leaves the
// kernel reading freed stack, and the probe reports eBPF unavailable on a
// host that has it (#17429).
func TestProbeProgAttrSurvivesAStackMove(t *testing.T) {
	var marker byte
	before := uintptr(unsafe.Pointer(&marker))
	a := newProbeProgAttr()
	growStack(64)
	runtime.GC() // shrinks the stack grown above: copied again
	b := newProbeProgAttr()
	if uintptr(unsafe.Pointer(&marker)) == before {
		t.Skip("the stack did not move: nothing shown")
	}
	if a.Insns != b.Insns || a.License != b.License {
		t.Fatalf("the probe attr's addresses moved with the stack (insns %#x then %#x, license %#x then %#x)", a.Insns, b.Insns, a.License, b.License)
	}
}

// growStack recurses through n frames of 4 KiB, so the goroutine's stack is
// copied to a larger one.
//
//go:noinline
func growStack(n int) byte {
	var pad [4096]byte
	pad[n%len(pad)] = byte(n)
	if n == 0 {
		return pad[0]
	}
	return growStack(n-1) + pad[n%len(pad)]
}
