// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

package commandrun

// EBPFTracingPreflight reports whether this process could trace with eBPF,
// probing exactly as `cilock run --trace` would. A nil error means eBPF is
// available; otherwise the error carries the probe's diagnosis and the
// remediation. It loads no tracer and runs nothing.
func EBPFTracingPreflight() error {
	if p := ebpfProbe(); !p.available {
		return ebpfUnavailableError(p)
	}
	return nil
}
