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
	"bytes"
	"compress/gzip"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// tracingPreemptEnv forces the decision for tests: "1" preemptible, "0" not.
const tracingPreemptEnv = "CILOCK_TRACING_PREEMPTIBLE"

// kernelTracingPreemption reads the running kernel's answer. A variable so a
// test can fake the kernel.
var kernelTracingPreemption = func() TracingPreemption {
	switch os.Getenv(tracingPreemptEnv) {
	case "1":
		return TracingPreemption{true, tracingPreemptEnv + "=1"}
	case "0":
		return TracingPreemption{false, tracingPreemptEnv + "=0"}
	}
	mode, _ := os.ReadFile("/sys/kernel/debug/sched/preempt")
	cmdline, _ := os.ReadFile("/proc/cmdline")
	return decideTracingPreemption(readKernelConfig(), parseDynamicPreempt(string(mode)), string(cmdline))
}

// KernelTracingPreemption is the running kernel's answer, the one the
// capture uses to choose its hooks.
func KernelTracingPreemption() TracingPreemption { return kernelTracingPreemption() }

// readKernelConfig is the running kernel's .config from /proc/config.gz or
// /boot/config-<release>, or nil.
func readKernelConfig() map[string]string {
	if b, err := os.ReadFile("/proc/config.gz"); err == nil {
		if zr, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
			if text, err := io.ReadAll(io.LimitReader(zr, 16<<20)); err == nil {
				return parseKernelConfig(string(text))
			}
		}
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return nil
	}
	b, err := os.ReadFile("/boot/config-" + unix.ByteSliceToString(u.Release[:]))
	if err != nil {
		return nil
	}
	return parseKernelConfig(string(b))
}
