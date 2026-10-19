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

//go:build linux && arm64

package commandrun

import "golang.org/x/sys/unix"

// arm64 has no open(2) or creat(2): the *at forms are the whole family.
func openFamilyCases() []openFamilyCase { return commonOpenFamily() }

func openFamilyNames() []string { return []string{"openat", "openat2", "open_by_handle_at"} }

func openFamilyOpen(name, path string) (int, error) { return openFamilyOpenCommon(name, path) }

// On arm64 the syscall number is x8, the arguments x0-x5, and the return
// value comes back in x0.
func openFamilyRegs(nr uint64, args []uint64) unix.PtraceRegs {
	var r unix.PtraceRegs
	r.Regs[8] = nr
	copy(r.Regs[:6], args)
	return r
}

func openFamilyExitRegs(nr, ret uint64) unix.PtraceRegs {
	var r unix.PtraceRegs
	r.Regs[8] = nr
	r.Regs[0] = ret
	return r
}
