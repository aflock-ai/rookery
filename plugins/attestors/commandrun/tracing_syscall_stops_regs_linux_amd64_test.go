// jade:ring local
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

package commandrun

import "golang.org/x/sys/unix"

// syscallEntryByRegs reports whether amd64 registers are at a syscall entry:
// the entry path stores -ENOSYS in rax before the tracer sees the stop.
func syscallEntryByRegs(regs unix.PtraceRegs) (entry, known bool) {
	return int64(regs.Rax) == -int64(unix.ENOSYS), true //nolint:gosec // G115: rax holds a signed return value
}
