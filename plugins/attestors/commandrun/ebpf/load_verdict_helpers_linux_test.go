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

	cebpf "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// Capability bits the loader needs. The object is kprobe programs: loading a
// tracing program takes CAP_BPF plus CAP_PERFMON (5.8+), or CAP_SYS_ADMIN,
// which implies both. CAP_BPF alone loads maps, not kprobes, and CAP_PERFMON
// alone loads nothing.
const (
	capSysAdmin = 21
	capPerfmon  = 38
	capBPF      = 39
)

// bpfLoadCapable reports whether an effective capability mask can load and
// attach the embedded kprobe programs.
func bpfLoadCapable(eff uint64) bool {
	has := func(bit uint) bool { return eff&(1<<bit) != 0 }
	return has(capSysAdmin) || (has(capBPF) && has(capPerfmon))
}

// bpfLoadCapabilities reports whether this process holds the capabilities
// that let it load the embedded programs, and the effective capability mask
// it saw, so a test that skips can say exactly what the runner lacked.
func bpfLoadCapabilities() (ok bool, capEff string) {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return false, "capget: " + err.Error()
	}
	eff := uint64(data[1].Effective)<<32 | uint64(data[0].Effective)
	return bpfLoadCapable(eff), fmt.Sprintf("CapEff=%016x", eff)
}

// embeddedLoadVerdict decides what a test that handed the embedded object to
// the verifier does with the result. fail means the object was rejected;
// skipReason, when set, names why this runner cannot judge it.
//
// The errno alone cannot tell the two apart: the verifier reports a rejected
// program as EACCES, the same errno a runner without CAP_BPF gets for a map
// create. So the capability probe decides. Without the capabilities every
// load error is a skip that names the gap. With them, only a CO-RE mismatch
// (the consumer rebuilds for that kernel) or a kernel that lacks a feature
// is a skip; EACCES, EPERM and everything else is the verifier saying no.
func embeddedLoadVerdict(err error, hasCaps bool) (fail bool, skipReason string) {
	if err == nil {
		return false, ""
	}
	switch {
	case !hasCaps:
		return false, "runner lacks CAP_SYS_ADMIN and CAP_BPF+CAP_PERFMON, so the load cannot be judged here: " + err.Error()
	case looksLikeCOREFailure(err):
		return false, "embedded object does not relocate against this kernel's BTF (the consumer rebuilds in that case): " + err.Error()
	case errors.Is(err, cebpf.ErrNotSupported):
		return false, "this kernel lacks a feature the object needs: " + err.Error()
	}
	return true, ""
}
