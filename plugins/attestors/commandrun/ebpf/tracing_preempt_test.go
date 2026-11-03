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

// The configs below are the matrix kernels' own (Ubuntu's annotations for
// 7.0.0-38 and 6.8, RHEL 8's 4.18), reduced to the lines the decision reads.
const (
	ubuntu2604Config = "CONFIG_PREEMPT_BUILD=y\nCONFIG_ARCH_HAS_PREEMPT_LAZY=y\n# CONFIG_PREEMPT is not set\nCONFIG_PREEMPT_LAZY=y\nCONFIG_PREEMPT_COUNT=y\nCONFIG_PREEMPTION=y\nCONFIG_PREEMPT_DYNAMIC=y\nCONFIG_PREEMPT_RCU=y\n"
	ubuntu2404Config = "CONFIG_PREEMPT_BUILD=y\nCONFIG_PREEMPT_VOLUNTARY=y\n# CONFIG_PREEMPT is not set\nCONFIG_PREEMPT_COUNT=y\nCONFIG_PREEMPTION=y\nCONFIG_PREEMPT_DYNAMIC=y\nCONFIG_PREEMPT_RCU=y\n"
	rhel8Config      = "CONFIG_PREEMPT_VOLUNTARY=y\n# CONFIG_PREEMPT is not set\n# CONFIG_PREEMPT_RCU is not set\n"
)

func TestDecideTracingPreemption(t *testing.T) {
	cases := []struct {
		name, config, mode, cmdline string
		nilConfig                   bool
		want                        bool
		reason                      string
	}{
		{name: "ubuntu 26.04 7.0 runs lazy", config: ubuntu2604Config, mode: "lazy", want: true, reason: "preempt=lazy (the running kernel)"},
		{name: "7.0 lazy, mode file unreadable", config: ubuntu2604Config, want: true, reason: "preempt=lazy (the kernel config)"},
		{name: "7.0 refuses preempt=voluntary at boot", config: ubuntu2604Config, cmdline: "ro preempt=voluntary", want: true, reason: "preempt=lazy (the kernel config)"},
		{name: "7.0 booted preempt=full", config: ubuntu2604Config, cmdline: "preempt=full", want: true, reason: "preempt=full (the boot command line)"},
		{name: "ubuntu 24.04 6.8 runs voluntary", config: ubuntu2404Config, mode: "voluntary", want: false, reason: "preempt=voluntary (the running kernel)"},
		{name: "6.8 booted preempt=full", config: ubuntu2404Config, cmdline: "quiet preempt=full", want: true, reason: "preempt=full (the boot command line)"},
		{name: "6.8 switched to full at runtime", config: ubuntu2404Config, mode: "full", cmdline: "preempt=voluntary", want: true, reason: "preempt=full (the running kernel)"},
		{name: "6.8 booted preempt=none, mode file unreadable", config: ubuntu2404Config, cmdline: "preempt=none", want: true, reason: "preempt=none (the boot command line) but CONFIG_PREEMPT_DYNAMIC"},
		{name: "6.8 voluntary config, mode file unreadable", config: ubuntu2404Config, want: true, reason: "preempt=voluntary (the kernel config) but CONFIG_PREEMPT_DYNAMIC"},
		{name: "6.8 booted preempt=none, still none", config: ubuntu2404Config, mode: "none", cmdline: "preempt=none", want: false, reason: "preempt=none (the running kernel)"},
		{name: "voluntary, not dynamic", config: "CONFIG_PREEMPT_VOLUNTARY=y\nCONFIG_PREEMPT_RCU=y\n", want: false, reason: "preempt=voluntary (the kernel config)"},
		{name: "rhel 8 has no preemptible rcu", config: rhel8Config, want: false, reason: "CONFIG_PREEMPT_RCU is off"},
		{name: "lazy without dynamic or preemptible rcu", config: "CONFIG_PREEMPT_LAZY=y\nCONFIG_PREEMPTION=y\n", want: false, reason: "CONFIG_PREEMPT_RCU is off"},
		{name: "rt", config: "CONFIG_PREEMPT_RT=y\n", want: true, reason: "CONFIG_PREEMPT_RT"},
		{name: "full, not dynamic", config: "CONFIG_PREEMPT=y\nCONFIG_PREEMPT_RCU=y\n", mode: "voluntary", want: true, reason: "preempt=full (the kernel config)"},
		{name: "no config", nilConfig: true, want: true, reason: "kernel config unreadable"},
		{name: "no model at all", config: "CONFIG_PREEMPT_RCU=y\n", want: true, reason: "preemption model unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := parseKernelConfig(tc.config)
			if tc.nilConfig {
				cfg = nil
			}
			got := decideTracingPreemption(cfg, tc.mode, tc.cmdline)
			if got.Preemptible != tc.want || !strings.HasPrefix(got.Reason, tc.reason) {
				t.Fatalf("got %+v, want preemptible=%v with reason %q...", got, tc.want, tc.reason)
			}
		})
	}
}

func TestParseDynamicPreempt(t *testing.T) {
	for in, want := range map[string]string{
		"full (lazy)\n":                "lazy",
		"none (voluntary) full lazy\n": "voluntary",
		"none voluntary (full)\n":      "full",
		"":                             "",
		"none voluntary full lazy\n":   "",
	} {
		if got := parseDynamicPreempt(in); got != want {
			t.Errorf("parseDynamicPreempt(%q) = %q, want %q", in, got, want)
		}
	}
}

// On a kernel that can preempt a fexit program, the raw syscall tracepoints
// come first and the attestation says why rank 1 was not used.
func TestOpenCapturePlanPreemptibleKernelPrefersRawTracepoint(t *testing.T) {
	preempt := TracingPreemption{Preemptible: true, Reason: "preempt=lazy (the running kernel)", Mode: "lazy"}
	a := &attachLog{}
	rank, tried := planOK(t, openCaptureInput{goarch: "amd64", kver: kver66, funcArgs: x86FuncArgs, attach: a.attach, preempt: preempt})
	if rank != openCaptureRawTp || !slices.Equal(a.calls, []int{openCaptureRawTp}) {
		t.Fatalf("rank %d after attaching %v, want rank 2 only", rank, a.calls)
	}
	if len(tried) != 1 || tried[0].Rank != openCaptureFexit || !strings.Contains(tried[0].Reason, "preempt=lazy") {
		t.Fatalf("tried = %+v, want rank 1 named with the preemption reason", tried)
	}

	// Without the tracepoints, rank 1 still beats the kretprobe pool.
	a = &attachLog{fail: map[int]error{openCaptureRawTp: errors.New("no sys_exit")}}
	rank, tried = planOK(t, openCaptureInput{goarch: "amd64", kver: kver66, funcArgs: x86FuncArgs, attach: a.attach, preempt: preempt})
	if rank != openCaptureFexit || !slices.Equal(a.calls, []int{openCaptureRawTp, openCaptureFexit}) {
		t.Fatalf("rank %d after attaching %v, want 2 then 1", rank, a.calls)
	}
	if len(tried) != 1 || tried[0].Rank != openCaptureRawTp {
		t.Fatalf("tried = %+v, want only rank 2's failure", tried)
	}

	// A forced rank is the rank, whatever the kernel.
	a = &attachLog{}
	rank, _ = planOK(t, openCaptureInput{forced: "1", goarch: "amd64", kver: kver66, funcArgs: x86FuncArgs, attach: a.attach, preempt: preempt})
	if rank != openCaptureFexit {
		t.Fatalf("forced rank 1 gave rank %d", rank)
	}
}

// A kprobe twin is only worth its speed where its skipped runs are counted
// (link info, 6.7 on). Before that, Debian 12's 6.1 in a container without
// debugfs reads as "assumed preemptible", and the twins left the born ledger
// off (security_file_open's misses unread: every open unhashed) and two more
// probes unmeasured. A trampoline program counts its own skips there.
func TestCapturePreemptionKeepsTrampolinesWhereKprobeMissesGoUncounted(t *testing.T) {
	debian12 := decideTracingPreemption(parseKernelConfig(ubuntu2404Config), "", "")
	if !debian12.Preemptible {
		t.Fatal("precondition: a dynamic voluntary kernel with its mode unreadable reads as preemptible")
	}
	got := capturePreemption(debian12, false)
	if got.Preemptible || !strings.HasPrefix(got.Reason, debian12.Reason) || !strings.Contains(got.Reason, "before 6.7") {
		t.Errorf("6.1, mode unreadable: %+v; want the trampoline hooks, with the kernel's reason kept", got)
	}
	if got := capturePreemption(debian12, true); got != debian12 {
		t.Errorf("with link info: %+v, want the kernel's answer unchanged", got)
	}
	vol := TracingPreemption{Preemptible: false, Reason: "preempt=voluntary", Mode: "voluntary"}
	if got := capturePreemption(vol, false); got != vol {
		t.Errorf("non-preemptible: %+v, want unchanged", got)
	}
	forced := TracingPreemption{Preemptible: true, Reason: tracingPreemptEnv + "=1", Mode: "forced"}
	if got := capturePreemption(forced, false); got != forced {
		t.Errorf("forced by %s: %+v, want the force kept", tracingPreemptEnv, got)
	}
}

// The kernel's preemption model is recorded as a mode, and kprobe skips go
// uncounted exactly where kernel code can be preempted (or that is not known)
// and no link reports a kprobe's missed count (before 6.7).
func TestKprobeSkipsUncountedBefore67OnAPreemptingKernel(t *testing.T) {
	full := decideTracingPreemption(parseKernelConfig(ubuntu2404Config), "full", "")
	vol := decideTracingPreemption(parseKernelConfig(ubuntu2404Config), "voluntary", "")
	unread := decideTracingPreemption(parseKernelConfig(ubuntu2404Config), "", "")
	rhel := decideTracingPreemption(parseKernelConfig(rhel8Config), "", "")
	if full.Mode != "full" || vol.Mode != "voluntary" || rhel.Mode != "voluntary" || unread.Mode != "voluntary" {
		t.Errorf("modes full %q voluntary %q rhel8 %q unread %q", full.Mode, vol.Mode, rhel.Mode, unread.Mode)
	}
	for _, tc := range []struct {
		name     string
		k        TracingPreemption
		linkInfo bool
		want     bool
	}{
		{"6.1 preempt=full", full, false, true},
		{"6.1 mode unreadable, so assumed preemptible", unread, false, true},
		{"6.1 voluntary", vol, false, false},
		{"rhel8 4.18 voluntary, no preemptible rcu", rhel, false, false},
		{"6.7+ preempt=full: link info counts kprobe skips", full, true, false},
	} {
		if got := kprobeSkipsUncounted(tc.k, tc.linkInfo); got != tc.want {
			t.Errorf("%s: kprobeSkipsUncounted = %v, want %v", tc.name, got, tc.want)
		}
	}
}
