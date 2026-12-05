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

package commandrun

import (
	"bytes"
	"errors"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/filecap"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// TestRemediationSetcapIsAGrantCilockAccepts: every setcap the two remediation
// messages print is one of filecap's grants, which filecap's
// TestTheDocumentedGrantIsAccepted proves a traced run accepts. They used to
// print cap_bpf,cap_perfmon+ep, which cilock refuses at start.
func TestRemediationSetcapIsAGrantCilockAccepts(t *testing.T) {
	probe := ebpfProbeResult{bpfSyscallExists: true, progLoadError: "operation not permitted", capEffective: "0", euid: 1000}
	msgs := []string{
		ebpfUnavailableError(probe).Error(),
		ptraceWarningBlock(ptraceWhy{kind: ptraceWhyProbe, probe: probe}, ptraceHost{btf: true, major: 6, minor: 8, kernel: "6.8.0"}),
	}
	setcap := regexp.MustCompile(`setcap (\S+)`)
	for _, msg := range msgs {
		got := setcap.FindAllStringSubmatch(msg, -1)
		if len(got) == 0 {
			t.Errorf("no setcap in:\n%s", msg)
		}
		for _, m := range got {
			if m[1] != filecap.TraceGrant && m[1] != filecap.TraceGrantFanotify {
				t.Errorf("prints setcap %s, want %s or %s", m[1], filecap.TraceGrant, filecap.TraceGrantFanotify)
			}
		}
	}
}

const warnHeadline = "WARNING: cilock is tracing this build with PTRACE"

// preStartWarning runs preStartTracingSetup with the probe and the tracer
// start stubbed, and returns what the warning writer received.
func preStartWarning(t *testing.T, mode string, probe ebpfProbeResult, startErr error) (string, error) {
	t.Helper()
	prevProbe, prevStart, prevOut := ebpfProbe, ebpfConsumerStart, ptraceWarningOut
	var buf bytes.Buffer
	ebpfProbe = func() ebpfProbeResult { return probe }
	ebpfConsumerStart = func() (*ebpf.Consumer, error) { return nil, startErr }
	ptraceWarningOut = &buf
	t.Cleanup(func() { ebpfProbe, ebpfConsumerStart, ptraceWarningOut = prevProbe, prevStart, prevOut })
	t.Setenv(EnvVarTraceMode, mode)
	r := &CommandRun{}
	err := r.preStartTracingSetup(exec.Command("true"))
	return buf.String(), err
}

func TestPtraceWarning_AutoFallbackNamesProbeReason(t *testing.T) {
	probe := ebpfProbeResult{bpfSyscallExists: true, progLoadError: "operation not permitted", capEffective: "0000000000000000", euid: 1000}
	out, err := preStartWarning(t, "", probe, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out, warnHeadline); n != 1 {
		t.Fatalf("warning printed %d times, want exactly 1:\n%s", n, out)
	}
	for _, want := range []string{
		"BPF_PROG_LOAD failed: operation not permitted",
		"lacks CAP_BPF and CAP_PERFMON (CapEff=0000000000000000, euid=1000)",
		"--cap-add BPF --cap-add PERFMON", "cap_add: [BPF, PERFMON]", "securityContext",
		"CONFIG_DEBUG_INFO_BTF=y", "run the cilock CLI under sudo", "22.4 min", "https://docs.cilock.dev/tracing#ebpf",
		"--capture-mode trace:ebpf",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("warning lacks %q:\n%s", want, out)
		}
	}
}

func TestPtraceWarning_ExplicitPtraceOnceAndSaysRequested(t *testing.T) {
	out, err := preStartWarning(t, "ptrace", ebpfProbeResult{available: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out, warnHeadline); n != 1 {
		t.Fatalf("warning printed %d times, want 1", n)
	}
	if !strings.Contains(out, "ptrace was requested") || !strings.Contains(out, "eBPF IS available on this host") {
		t.Errorf("explicit request not explained:\n%s", out)
	}
}

func TestPtraceWarning_TracerStartFailureOnce(t *testing.T) {
	out, err := preStartWarning(t, "auto", ebpfProbeResult{available: true},
		errors.New("instantiate BPF: map task_storage: map create: invalid argument"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out, warnHeadline) != 1 || !strings.Contains(out, "the tracer could not start: instantiate BPF: map task_storage") {
		t.Fatalf("tracer-start fallback not reported once with its cause:\n%s", out)
	}
}

// An eBPF run selects eBPF and carries no ptrace reason, so nothing is printed.
func TestPtraceWarning_EBPFSelectionHasNoPtraceReason(t *testing.T) {
	prev := ebpfProbe
	t.Cleanup(func() { ebpfProbe = prev })
	ebpfProbe = func() ebpfProbeResult { return ebpfProbeResult{available: true} }
	for _, req := range []string{"", "auto", "ebpf"} {
		t.Setenv(EnvVarTraceMode, req)
		mode, _, why, err := selectTraceModeDetailed()
		if err != nil || mode != traceModeEBPF || why != nil {
			t.Fatalf("request %q = %v, %+v, %v; want eBPF with no ptrace reason", req, mode, why, err)
		}
	}
}

func TestPtraceWarning_ExplicitEBPFFailureStaysHardError(t *testing.T) {
	out, err := preStartWarning(t, "ebpf", ebpfProbeResult{bpfSyscallExists: true, progLoadError: "operation not permitted"}, nil)
	if err == nil {
		t.Fatal("explicit ebpf with a failed probe must be a hard error")
	}
	if out != "" {
		t.Fatalf("a hard error must not also print the ptrace warning:\n%s", out)
	}
	out, err = preStartWarning(t, "ebpf", ebpfProbeResult{available: true}, errors.New("boom"))
	if err == nil || out != "" {
		t.Fatalf("explicit ebpf with a tracer start failure: err=%v out=%q", err, out)
	}
}

func TestPtraceWarningBlock_ReasonsFromHost(t *testing.T) {
	// CapEff holds bits 38 and 39: no capability is missing, so the block
	// must not blame one or the sysctl, but it still reports BTF and kernel.
	probe := ebpfProbeResult{bpfSyscallExists: true, mapCreateError: "invalid argument", capEffective: "000000c000000000", euid: 0}
	got := ptraceWarningBlock(ptraceWhy{kind: ptraceWhyProbe, probe: probe},
		ptraceHost{kernel: "4.18.0-553.el8", major: 4, minor: 18, btf: false, unprivBPF: "2"})
	for _, want := range []string{"no kernel BTF at /sys/kernel/btf/vmlinux", "kernel 4.18.0-553.el8 is older than 5.8"} {
		if !strings.Contains(got, want) {
			t.Errorf("block lacks %q:\n%s", want, got)
		}
	}
	for _, bad := range []string{"lacks CAP_", "unprivileged_bpf_disabled"} {
		if strings.Contains(got, bad) {
			t.Errorf("block wrongly says %q:\n%s", bad, got)
		}
	}
	noCaps := ebpfProbeResult{bpfSyscallExists: true, progLoadError: "operation not permitted", capEffective: "0", euid: 1000}
	got = ptraceWarningBlock(ptraceWhy{kind: ptraceWhyProbe, probe: noCaps}, ptraceHost{btf: true, unprivBPF: "2", major: 6, minor: 1, kernel: "6.1.0"})
	if !strings.Contains(got, "kernel.unprivileged_bpf_disabled=2") || !strings.Contains(got, "lacks CAP_BPF and CAP_PERFMON") {
		t.Errorf("unprivileged case not explained:\n%s", got)
	}
}

func TestMissingEBPFCaps(t *testing.T) {
	cases := map[string][]string{
		"000000c000000000": nil,
		"0000008000000000": {"CAP_PERFMON"},
		"0000004000000000": {"CAP_BPF"},
		"0":                {"CAP_BPF", "CAP_PERFMON"},
	}
	for mask, want := range cases {
		got, ok := missingEBPFCaps(mask)
		if !ok || strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("missingEBPFCaps(%s) = %v, %v; want %v", mask, got, ok, want)
		}
	}
	if _, ok := missingEBPFCaps("zz"); ok {
		t.Error("unparsable mask reported as readable")
	}
}

func TestParseKernelMajorMinor(t *testing.T) {
	for rel, want := range map[string][2]int{"5.15.0-1-azure": {5, 15}, "6.1.0": {6, 1}, "4.18.0-553.el8": {4, 18}, "junk": {0, 0}, "5.x": {0, 0}} {
		if a, b := parseKernelMajorMinor(rel); a != want[0] || b != want[1] {
			t.Errorf("%q = %d.%d, want %v", rel, a, b, want)
		}
	}
}
