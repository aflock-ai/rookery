// Copyright 2026 TestifySec, Inc.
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

// Privileged runs f with the tracer's capabilities effective on f's thread.
// Under file capabilities a capability is effective only on a thread inside
// it (docs/design/planned/cilock-file-capabilities.md 2.3), so each goroutine
// Open starts for privileged work wraps its body in it: the parallel loader,
// the parallel attach and the kallsyms and debugfs reads. commandrun sets it;
// the default only calls f, which is what a root or sudo tracer needs.
var Privileged = func(f func() error) error { return f() }

// RebuildAllowed reports whether a CO-RE failure may rebuild the object from
// the embedded source. The rebuild runs clang and bpftool from PATH and
// loads what they produce, so under file capabilities, where PATH is the
// caller's, commandrun turns it off.
var RebuildAllowed = func() bool { return true }

// privileged is Privileged for a body that reports nothing back; a hook
// failure leaves the body unrun, which its caller must treat as "unknown".
func privileged(f func()) {
	_ = Privileged(func() error { f(); return nil })
}

// privilegedAddr is f's address, or 0 (not found) when the hook failed
// before running it.
func privilegedAddr(f func() uint64) uint64 {
	var a uint64
	if err := Privileged(func() error { a = f(); return nil }); err != nil {
		return 0
	}
	return a
}
