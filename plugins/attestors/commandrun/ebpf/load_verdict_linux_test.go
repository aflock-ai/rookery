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
	"testing"

	cebpf "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// The verifier reports a rejected program as EACCES, the same errno a runner
// without CAP_BPF gets for a map create. A skip keyed on the errno therefore
// hides a rejected object wherever it is run (#12542 review, fail-open). The
// decision has to come from the capability probe: with the capabilities
// present, every load error that is not a CO-RE mismatch or a missing kernel
// feature is a rejection and fails.
func TestEmbeddedLoadVerdict_RejectionUnderCapabilitiesFails(t *testing.T) {
	verifierEACCES := fmt.Errorf("program kprobe_openat: load program: permission denied: %w", unix.EACCES)
	verifierEPERM := fmt.Errorf("program kprobe_openat: load program: %w", unix.EPERM)
	for _, err := range []error{verifierEACCES, verifierEPERM, errors.New("program kprobe_openat: load program: invalid argument: R1 invalid mem access")} {
		fail, skip := embeddedLoadVerdict(err, true)
		if !fail || skip != "" {
			t.Errorf("with capabilities, %v was not a failure (fail=%v skip=%q): a rejected object would be skipped", err, fail, skip)
		}
	}
}

func TestEmbeddedLoadVerdict_MissingCapabilitiesSkipWithReason(t *testing.T) {
	err := fmt.Errorf("map events: map create: %w", unix.EPERM)
	fail, skip := embeddedLoadVerdict(err, false)
	if fail || skip == "" {
		t.Fatalf("without capabilities the load error must be a skip with a reason, got fail=%v skip=%q", fail, skip)
	}
}

func TestEmbeddedLoadVerdict_KernelMismatchesSkipUnderCapabilities(t *testing.T) {
	core := errors.New("load program: bad CO-RE relocation: instruction poisoned by CO-RE @ :0")
	for _, err := range []error{core, fmt.Errorf("attach: %w", cebpf.ErrNotSupported)} {
		fail, skip := embeddedLoadVerdict(err, true)
		if fail || skip == "" {
			t.Errorf("%v must skip (this kernel cannot judge the object), got fail=%v skip=%q", err, fail, skip)
		}
	}
}

func TestEmbeddedLoadVerdict_SuccessIsNeither(t *testing.T) {
	if fail, skip := embeddedLoadVerdict(nil, true); fail || skip != "" {
		t.Fatalf("a clean load reported fail=%v skip=%q", fail, skip)
	}
}

// Loading a kprobe program takes CAP_BPF and CAP_PERFMON together, or
// CAP_SYS_ADMIN. A runner with CAP_BPF alone cannot load the object; treating
// it as capable would turn its permission failure into a "verifier rejection"
// (#12551 review round 1).
func TestBPFLoadCapable_NeedsPerfmonWithBPF(t *testing.T) {
	bit := func(n uint) uint64 { return 1 << n }
	cases := []struct {
		name string
		eff  uint64
		want bool
	}{
		{"nothing", 0, false},
		{"CAP_BPF alone", bit(capBPF), false},
		{"CAP_PERFMON alone", bit(capPerfmon), false},
		{"CAP_BPF and CAP_PERFMON", bit(capBPF) | bit(capPerfmon), true},
		{"CAP_SYS_ADMIN alone", bit(capSysAdmin), true},
		{"root's full mask", 0x000001ffffffffff, true},
		{"the unprivileged container mask", 0x00000000a80425fb, false},
	}
	for _, tc := range cases {
		if got := bpfLoadCapable(tc.eff); got != tc.want {
			t.Errorf("%s (%016x): capable=%v, want %v", tc.name, tc.eff, got, tc.want)
		}
	}
}

func TestBPFLoadCapabilities_ReportsTheMask(t *testing.T) {
	ok, capEff := bpfLoadCapabilities()
	if capEff == "" {
		t.Fatal("capability probe returned no mask to report")
	}
	t.Logf("bpf load capabilities: ok=%v %s", ok, capEff)
}
