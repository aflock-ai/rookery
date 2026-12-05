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

// Trace mode selection and capability detection (#167 follow-up).
//
// Policy (Phase 2 — task #79):
//   - DEFAULT / auto: probe eBPF; if available use it, otherwise fall
//     back silently to ptrace+seccomp. Operators get tracing either
//     way; the choice is logged at startup so the attestation records
//     which backend produced it.
//   - EXPLICIT eBPF (CILOCK_TRACE_MODE=ebpf): probe eBPF; fail loudly
//     if unavailable. For high-stakes builds where ptrace's coverage
//     gap is unacceptable.
//   - EXPLICIT ptrace (CILOCK_TRACE_MODE=ptrace): skip detection,
//     use ptrace+seccomp. For environments where eBPF is known
//     unavailable (most non-root container configs) and the operator
//     wants to skip the probe latency.
//
// The detection probe mirrors the standalone tool at
// .github/probes/trace-capability-probe — kept identical so changes
// to the probe surface keep both in sync. See that tool's README for
// the matrix of GH Actions configurations tested.

package commandrun

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/aflock-ai/rookery/attestation/filecap"
	"golang.org/x/sys/unix"
)

// traceMode is the resolved backend choice for this run.
type traceMode int

const (
	traceModeEBPF traceMode = iota
	traceModePtrace
)

func (m traceMode) String() string {
	switch m {
	case traceModeEBPF:
		return "ebpf"
	case traceModePtrace:
		return "ptrace+seccomp"
	default:
		return fmt.Sprintf("unknown(%d)", int(m))
	}
}

// traceModeFromBackend maps a recorded backend name (traceMode.String())
// back to the mode. ok is false for anything else, including "".
func traceModeFromBackend(name string) (traceMode, bool) {
	switch name {
	case traceModeEBPF.String():
		return traceModeEBPF, true
	case traceModePtrace.String():
		return traceModePtrace, true
	}
	return 0, false
}

// selectTraceMode resolves the trace backend by inspecting the env
// var and (for the default case) probing eBPF availability. Returns
// the chosen mode, or a non-nil error if the requested backend is
// unavailable.
//
// On error, the error message is structured for human readers — it
// includes remediation steps the user can copy-paste into their CI
// config. Caller should print err.Error() to stderr and exit.
func selectTraceMode() (traceMode, error) {
	mode, _, err := selectTraceModeWithReason()
	return mode, err
}

// selectTraceModeWithReason is selectTraceMode plus why that backend was
// chosen, recorded in _meta.host.tracer.reason.
func selectTraceModeWithReason() (traceMode, string, error) {
	mode, reason, _, err := selectTraceModeDetailed()
	return mode, reason, err
}

// selectTraceModeDetailed is selectTraceModeWithReason plus, when it chose
// ptrace, the structured reason the ptrace warning prints (nil for eBPF).
// It prints nothing: preStartTracingSetup warns once, after it has also
// seen whether the eBPF tracer started.
func selectTraceModeDetailed() (traceMode, string, *ptraceWhy, error) {
	requested := strings.ToLower(strings.TrimSpace(os.Getenv(EnvVarTraceMode)))
	if err := RejectNonTracerBackend(requested); err != nil {
		return 0, "", nil, fmt.Errorf("%s: %w", EnvVarTraceMode, err)
	}

	switch requested {
	case traceModeNamePtrace:
		// Explicit opt-in: skip detection.
		return traceModePtrace, "requested", &ptraceWhy{kind: ptraceWhyRequested}, nil

	case "ebpf":
		// Explicit eBPF: probe; FAIL loudly if unavailable.
		probe := ebpfProbe()
		if probe.available {
			return traceModeEBPF, "requested; eBPF probe passed", nil, nil
		}
		return 0, "", nil, ebpfUnavailableError(probe)

	case "", "auto":
		// Default / auto: probe eBPF; on failure, fall back to ptrace
		// (with the loud ptrace warning). Operators get tracing either way. The chosen
		// backend is logged in logTraceModeStartup and recorded in
		// the attestation, so downstream verifiers can tell which
		// path produced the data. Closes task #79.
		probe := ebpfProbe()
		if probe.available {
			return traceModeEBPF, "auto; eBPF probe passed", nil, nil
		}
		// Auto-fallback. The framed ptrace warning (warnPtraceBackend)
		// carries the probe result; full diagnostic: CILOCK_TRACE_MODE=ebpf.
		return traceModePtrace, "auto; eBPF unavailable: " + probe.summary(),
			&ptraceWhy{kind: ptraceWhyProbe, probe: probe}, nil

	default:
		return 0, "", nil, fmt.Errorf("CILOCK_TRACE_MODE=%q is not recognized; valid values: ebpf, ptrace, auto", requested)
	}
}

// ebpfProbe is the eBPF capability probe selectTraceMode consults. A variable
// so tests can force the auto-mode ptrace fallback on a host that HAS eBPF,
// which is the only way that path gets exercised on a privileged CI runner.
var ebpfProbe = probeEBPFAvailable

// ebpfProbeResult records why eBPF was or was not available, so the
// error message can be specific.
type ebpfProbeResult struct {
	available        bool
	bpfSyscallExists bool
	mapCreateError   string // empty if succeeded
	progLoadError    string // empty if succeeded
	capEffective     string
	euid             int
}

// summary returns a one-line reason for the eBPF unavailability,
// suitable for inline fallback messages. Used by the auto-fallback
// path which logs to stderr without exiting.
func (r ebpfProbeResult) summary() string {
	switch {
	case !r.bpfSyscallExists:
		return "bpf(2) syscall returned ENOSYS"
	case r.mapCreateError != "":
		return "BPF_MAP_CREATE failed: " + r.mapCreateError
	case r.progLoadError != "":
		return "BPF_PROG_LOAD failed: " + r.progLoadError
	default:
		return "unknown reason"
	}
}

// probeEBPFAvailable tries the minimum bpf(2) operations cilock needs
// (currently: BPF_MAP_CREATE + BPF_PROG_LOAD with PROG_TYPE_KPROBE).
// Returns success if both work; the result struct records why for
// the error message.
// MAP_CREATE + PROG_LOAD; pulling it apart would lose the audit trail.
//
//nolint:funlen // raw bpf(2) probe: minimum syscall sequence to test
func probeEBPFAvailable() ebpfProbeResult {
	var r ebpfProbeResult
	r.euid = os.Geteuid()

	if status, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "CapEff:") {
				r.capEffective = strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
				break
			}
		}
	}

	const (
		bpfMapCreate      = 0
		bpfProgLoad       = 5
		bpfMapTypeHash    = 1
		bpfProgTypeKprobe = 2
	)
	sysBpf := uintptr(321) // amd64 default
	if runtime.GOARCH == "arm64" {
		sysBpf = 280
	}

	// 1. BPF_MAP_CREATE
	type bpfMapAttr struct {
		MapType    uint32
		KeySize    uint32
		ValueSize  uint32
		MaxEntries uint32
		MapFlags   uint32
	}
	mapAttr := bpfMapAttr{
		MapType:    bpfMapTypeHash,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 16,
	}
	mapFd, _, errno := syscall.Syscall(sysBpf, bpfMapCreate,
		uintptr(unsafe.Pointer(&mapAttr)), unsafe.Sizeof(mapAttr)) //nolint:gosec // G103: bpf(2) requires an unsafe pointer to the attr struct by syscall contract
	if errno != 0 {
		if errors.Is(errno, unix.ENOSYS) {
			r.bpfSyscallExists = false
			r.mapCreateError = "bpf(2) syscall not available (kernel too old or removed?)"
			return r
		}
		r.bpfSyscallExists = true
		r.mapCreateError = errno.Error()
		return r
	}
	r.bpfSyscallExists = true
	_ = syscall.Close(int(mapFd)) //nolint:gosec // G115: kernel fd values fit in int

	// 2. BPF_PROG_LOAD — trivial kprobe program: r0=0; exit.
	progAttr := newProbeProgAttr()
	progFd, errno := retryEAGAIN(probeLoadAttempts, func() (uintptr, syscall.Errno) {
		fd, _, e := syscall.Syscall(sysBpf, bpfProgLoad,
			uintptr(unsafe.Pointer(&progAttr)), unsafe.Sizeof(progAttr)) //nolint:gosec // G103: see above
		return fd, e
	})
	if errno != 0 {
		r.progLoadError = errno.Error()
		return r
	}
	_ = syscall.Close(int(progFd)) //nolint:gosec // G115: same

	r.available = true
	return r
}

// probeInsn is one eBPF instruction (struct bpf_insn).
type probeInsn struct {
	Code   uint8
	DstReg uint8
	Off    int16
	Imm    int32
}

// probeProgAttr is the BPF_PROG_LOAD attr prefix the probe passes.
type probeProgAttr struct {
	ProgType    uint32
	InsnCnt     uint32
	Insns       uint64
	License     uint64
	LogLevel    uint32
	LogSize     uint32
	LogBuf      uint64
	KernVersion uint32
	_pad        uint32
}

// The probe's program and license live in package variables: the attr
// carries their addresses as integers, which the runtime neither keeps alive
// nor updates. As locals they sat on the goroutine's stack, and a stack the
// runtime grows or shrinks (a GC at a call's preemption check, between
// building the attr and the bpf call) is copied elsewhere and the old one
// freed, so the kernel could read another goroutine's bytes as the program
// and the probe reported eBPF unavailable on a host that has it (#17429).
// Package variables never move.
var (
	probeInsns = [...]probeInsn{
		{Code: 0xb7, Imm: 0}, // BPF_MOV64_IMM(BPF_REG_0, 0)
		{Code: 0x95},         // BPF_EXIT_INSN
	}
	probeLicense = [...]byte{'G', 'P', 'L', 0}
)

// newProbeProgAttr is the attr loading the probe's kprobe program.
func newProbeProgAttr() probeProgAttr {
	const bpfProgTypeKprobe = 2
	return probeProgAttr{
		ProgType: bpfProgTypeKprobe,
		InsnCnt:  uint32(len(probeInsns)),
		Insns:    uint64(uintptr(unsafe.Pointer(&probeInsns[0]))),   //nolint:gosec // G103: bpf attr expects a userspace pointer as u64; the target never moves
		License:  uint64(uintptr(unsafe.Pointer(&probeLicense[0]))), //nolint:gosec // G103: same
	}
}

// probeLoadAttempts bounds the probe's BPF_PROG_LOAD retries on EAGAIN, as
// libbpf's PROG_LOAD_ATTEMPTS does.
const probeLoadAttempts = 5

// retryEAGAIN runs call until it returns anything but EAGAIN, at most
// attempts times. BPF_PROG_LOAD fails with EAGAIN when a signal is pending
// while the verifier runs (kernel c3494801cd17), and a Go process takes
// signals all the time (SIGURG preempts goroutines); libbpf retries for that
// reason (86edaed37963). Without it a root process with every capability read
// the EAGAIN as "eBPF unavailable" and traced the build with ptrace (#17132).
func retryEAGAIN(attempts int, call func() (uintptr, syscall.Errno)) (uintptr, syscall.Errno) {
	var fd uintptr
	var errno syscall.Errno
	for range attempts {
		if fd, errno = call(); errno != unix.EAGAIN {
			break
		}
	}
	return fd, errno
}

// ebpfUnavailableError builds the user-facing error explaining how to
// either enable eBPF or opt into the ptrace fallback.
func ebpfUnavailableError(p ebpfProbeResult) error {
	var b strings.Builder
	b.WriteString("eBPF tracing is unavailable in this environment.\n\n")

	b.WriteString("Detail:\n")
	if !p.bpfSyscallExists {
		b.WriteString("  bpf(2) syscall is not implemented on this kernel.\n")
	} else if p.mapCreateError != "" {
		fmt.Fprintf(&b, "  bpf(BPF_MAP_CREATE) failed: %s\n", p.mapCreateError)
	} else if p.progLoadError != "" {
		fmt.Fprintf(&b, "  bpf(BPF_PROG_LOAD) failed: %s\n", p.progLoadError)
	}
	if p.capEffective != "" {
		fmt.Fprintf(&b, "  Current process capEff=%s, euid=%d.\n", p.capEffective, p.euid)
		b.WriteString("  eBPF requires CAP_BPF (bit 39) + CAP_PERFMON (bit 38).\n")
	}
	b.WriteString("\n")

	b.WriteString("To enable eBPF tracing (significantly faster than ptrace+seccomp):\n\n")
	b.WriteString("  [1] Grant capabilities to the cilock binary:\n")
	b.WriteString("        sudo setcap " + filecap.TraceGrant + " \"$(command -v cilock)\"\n")
	b.WriteString("      (with fanotify: sudo setcap " + filecap.TraceGrantFanotify + " \"$(command -v cilock)\")\n")
	b.WriteString("      (cilock-action does not do this; on a hosted GitHub Actions runner,\n")
	b.WriteString("      run the cilock CLI under sudo instead)\n\n")
	b.WriteString("  [2] Or run cilock as root:\n")
	b.WriteString("        sudo cilock run ...\n\n")
	b.WriteString("  [3] Docker — add the required capabilities to the container:\n")
	b.WriteString("        docker run \\\n")
	b.WriteString("          --cap-add=BPF \\\n")
	b.WriteString("          --cap-add=PERFMON \\\n")
	b.WriteString("          your-image cilock run ...\n\n")
	b.WriteString("  [4] GitHub Actions with a container: config:\n")
	b.WriteString("        jobs:\n")
	b.WriteString("          build:\n")
	b.WriteString("            runs-on: ubuntu-latest\n")
	b.WriteString("            container:\n")
	b.WriteString("              image: your-image\n")
	b.WriteString("              options: --cap-add=BPF --cap-add=PERFMON\n\n")
	b.WriteString("  [5] Kubernetes — set the pod securityContext:\n")
	b.WriteString("        securityContext:\n")
	b.WriteString("          capabilities:\n")
	b.WriteString("            add: [\"BPF\", \"PERFMON\"]\n\n")

	b.WriteString("Alternatively, opt into the slower ptrace+seccomp tracing instead:\n\n")
	b.WriteString("  export CILOCK_TRACE_MODE=ptrace\n\n")
	b.WriteString("  Note: ptrace+seccomp is significantly slower than eBPF for typical builds.\n")
	b.WriteString("  Use this only if eBPF cannot be enabled in your environment.\n")

	return errors.New(b.String())
}

// logTraceModeStartup writes a one-line stderr message announcing the
// chosen mode at trace start, so users can see what cilock picked in
// their build logs.
func logTraceModeStartup(mode traceMode, requested string) {
	switch mode {
	case traceModeEBPF:
		fmt.Fprintf(os.Stderr, "cilock: tracing mode = eBPF (kernel-side capture)\n")
	case traceModePtrace:
		if requested == traceModeNamePtrace {
			fmt.Fprintf(os.Stderr, "cilock: tracing mode = ptrace+seccomp (explicitly requested via CILOCK_TRACE_MODE=ptrace)\n")
		} else {
			fmt.Fprintf(os.Stderr, "cilock: tracing mode = ptrace+seccomp\n")
		}
	}
}
