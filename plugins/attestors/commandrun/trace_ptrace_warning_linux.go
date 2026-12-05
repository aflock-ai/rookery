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
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/aflock-ai/rookery/attestation/filecap"
	"golang.org/x/sys/unix"
)

// ptraceWarningDoc is the tracing page the warning points at. It is the link
// the older one-line note already used; the page itself is published
// outside this repository.
const ptraceWarningDoc = "https://docs.cilock.dev/tracing#ebpf"

// Kernel floors the eBPF tracer needs, from the code that enforces them:
// CAP_BPF and CAP_PERFMON arrived in 5.8 (ebpf/openat_consumer.go), and the
// tracer's task_storage map in 5.11 (preStartTracingSetup).
const (
	ebpfCapKernelMajor, ebpfCapKernelMinor   = 5, 8
	ebpfTaskKernelMajor, ebpfTaskKernelMinor = 5, 11
	capPerfmonBit, capBPFBit                 = 38, 39
)

// ptraceWhyKind says how the run came to use ptrace.
type ptraceWhyKind int

const (
	ptraceWhyRequested  ptraceWhyKind = iota // the operator asked for ptrace
	ptraceWhyProbe                           // auto mode: the eBPF probe failed
	ptraceWhyTracerFail                      // auto mode: probe passed, the tracer could not start
)

// ptraceWhy is everything the warning says about why eBPF was not used.
type ptraceWhy struct {
	kind ptraceWhyKind
	// probe is the eBPF probe result: the failed one (ptraceWhyProbe), or for
	// an explicit request the one run only to tell the operator whether eBPF
	// would have worked.
	probe ebpfProbeResult
	// startErr is the tracer start error (ptraceWhyTracerFail).
	startErr error
}

// ptraceHost is what the warning reads from the host to explain the failure.
type ptraceHost struct {
	kernel       string // uname release, "" when unreadable
	major, minor int    // parsed from kernel; 0, 0 when unparsable
	btf          bool   // /sys/kernel/btf/vmlinux exists
	unprivBPF    string // kernel.unprivileged_bpf_disabled, "" when unreadable
}

func readPtraceHost() ptraceHost {
	var h ptraceHost
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		h.kernel = strings.TrimRight(string(u.Release[:]), "\x00")
		h.major, h.minor = parseKernelMajorMinor(h.kernel)
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err == nil {
		h.btf = true
	}
	if b, err := os.ReadFile("/proc/sys/kernel/unprivileged_bpf_disabled"); err == nil {
		h.unprivBPF = strings.TrimSpace(string(b))
	}
	return h
}

// parseKernelMajorMinor reads "5.15.0-1-azure" as 5, 15; 0, 0 on anything else.
func parseKernelMajorMinor(rel string) (int, int) {
	parts := strings.SplitN(rel, ".", 3)
	if len(parts) < 2 {
		return 0, 0
	}
	maj, err1 := strconv.Atoi(parts[0])
	digits := parts[1]
	for i, c := range digits {
		if c < '0' || c > '9' {
			digits = digits[:i]
			break
		}
	}
	minor, err2 := strconv.Atoi(digits)
	if err1 != nil || err2 != nil {
		return 0, 0
	}
	return maj, minor
}

func kernelBelow(h ptraceHost, major, minor int) bool {
	if h.major == 0 {
		return false // unknown is not "too old"
	}
	return h.major < major || (h.major == major && h.minor < minor)
}

// missingEBPFCaps names which of CAP_BPF and CAP_PERFMON the CapEff mask lacks.
// ok is false when the mask is unreadable.
func missingEBPFCaps(capEff string) (missing []string, ok bool) {
	mask, err := strconv.ParseUint(capEff, 16, 64)
	if err != nil {
		return nil, false
	}
	if mask&(1<<capBPFBit) == 0 {
		missing = append(missing, "CAP_BPF")
	}
	if mask&(1<<capPerfmonBit) == 0 {
		missing = append(missing, "CAP_PERFMON")
	}
	return missing, true
}

// reasons lists why eBPF was not used, most specific first.
func (w ptraceWhy) reasons(h ptraceHost) []string {
	var out []string
	switch w.kind {
	case ptraceWhyRequested:
		out = append(out, "ptrace was requested (--capture-mode trace:ptrace or CILOCK_TRACE_MODE=ptrace); the eBPF probe was skipped")
		if w.probe.available {
			out = append(out, "eBPF IS available on this host: remove the override and cilock will use it")
		}
		return out
	case ptraceWhyTracerFail:
		out = append(out, "the eBPF probe passed but the tracer could not start: "+w.startErr.Error())
	default:
		out = append(out, "the eBPF probe failed: "+w.probe.summary())
	}
	if w.kind == ptraceWhyProbe && w.probe.capEffective != "" {
		if missing, ok := missingEBPFCaps(w.probe.capEffective); ok && len(missing) > 0 {
			out = append(out, fmt.Sprintf("this process lacks %s (CapEff=%s, euid=%d)",
				strings.Join(missing, " and "), w.probe.capEffective, w.probe.euid))
			if h.unprivBPF != "" && h.unprivBPF != "0" {
				out = append(out, "kernel.unprivileged_bpf_disabled="+h.unprivBPF+", so only a privileged process may load BPF")
			}
		}
	}
	if !h.btf {
		out = append(out, "no kernel BTF at /sys/kernel/btf/vmlinux (needs CONFIG_DEBUG_INFO_BTF=y)")
	}
	switch {
	case kernelBelow(h, ebpfCapKernelMajor, ebpfCapKernelMinor):
		out = append(out, fmt.Sprintf("kernel %s is older than 5.8 (no CAP_BPF/CAP_PERFMON); the tracer needs 5.11", h.kernel))
	case kernelBelow(h, ebpfTaskKernelMajor, ebpfTaskKernelMinor):
		out = append(out, fmt.Sprintf("kernel %s is older than 5.11, which the tracer's task_storage map needs", h.kernel))
	}
	return out
}

// ptraceWarningBlock renders the framed warning. Every line is plain text so
// it reads in a CI log with no ANSI support.
func ptraceWarningBlock(w ptraceWhy, h ptraceHost) string {
	const bar = "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, "!! "+format+"\n", a...) }
	b.WriteString(bar + "\n")
	line("WARNING: cilock is tracing this build with PTRACE, the slow backend.")
	line("")
	line("Cost: ptrace stops the build at every syscall. Measured, not estimated:")
	line("  - ~160 Go compiles took 22.4 min under ptrace vs ~2 min untraced, up to")
	line("    ~10x (testifysec/judge merge-queue build log, 2026-11-12).")
	line("  - ptrace was 2.17x slower than eBPF on a Go build (rookery LEARNINGS.md),")
	line("    and 4.1x vs 2.2x untraced on a Java build (tracebench, 2026-10-12).")
	line("  - judge-api rebuild, ~160 recompiles, loaded builder, median of 3: ptrace")
	line("    570 s, eBPF 338 s (untraced 181-292 s); 2026-11-12.")
	line("")
	line("Why eBPF was not used:")
	for _, r := range w.reasons(h) {
		line("  * %s", r)
	}
	line("")
	line("What to do (eBPF needs a 5.11+ kernel with BTF, and CAP_BPF + CAP_PERFMON):")
	line("  Host / VM / self-hosted runner: run cilock as root (sudo cilock run ...) or")
	line("      sudo setcap %s \"$(command -v cilock)\"", filecap.TraceGrant)
	line("      (with fanotify: sudo setcap %s \"$(command -v cilock)\")", filecap.TraceGrantFanotify)
	line("  GitHub-hosted runner: run the cilock CLI under sudo. cilock-action grants no caps.")
	line("  Docker:         docker run --cap-add BPF --cap-add PERFMON ...")
	line("  Docker Compose: cap_add: [BPF, PERFMON]")
	line("  Kubernetes:     securityContext: { capabilities: { add: [\"BPF\", \"PERFMON\"] } }")
	line("  Kernel:         build with CONFIG_DEBUG_INFO_BTF=y (check /sys/kernel/btf/vmlinux)")
	line("  Add SYS_ADMIN only for the fanotify output-integrity gate; eBPF does not need it.")
	line("  Details: %s", ptraceWarningDoc)
	line("To require eBPF and fail instead of falling back: --capture-mode trace:ebpf")
	b.WriteString(bar + "\n")
	return b.String()
}

// ptraceWarningOut is where the warning goes; a variable so tests capture it.
var ptraceWarningOut io.Writer = os.Stderr

// warnPtraceBackend prints the warning block once. The caller is
// preStartTracingSetup, which runs once per traced run and has just resolved
// the backend.
func warnPtraceBackend(w ptraceWhy) {
	if w.kind == ptraceWhyRequested {
		w.probe = ebpfProbe()
	}
	_, _ = fmt.Fprint(ptraceWarningOut, ptraceWarningBlock(w, readPtraceHost()))
}
