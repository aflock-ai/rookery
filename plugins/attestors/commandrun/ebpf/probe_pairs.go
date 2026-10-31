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
	"slices"
	"strings"
)

// unpairedEntries returns the entry probes (kprobe_X) that attached while
// their return probe (kretprobe_X, in progs) did not. Such an entry only
// stashes the call's arguments: the event is emitted from the return, so
// every call of that syscall is lost, with no drop counted (#15543).
func unpairedEntries(progs []string, attached func(string) bool) []string {
	var out []string
	for _, p := range progs {
		rest, ok := strings.CutPrefix(p, "kprobe_")
		if !ok {
			continue
		}
		ret := "kretprobe_" + rest
		if slices.Contains(progs, ret) && attached(p) && !attached(ret) {
			out = append(out, p)
		}
	}
	return out
}

// openFamilySyscalls are the syscalls whose probes record an open: the entry
// stashes the arguments, the return emits the EVT_OPENAT record.
var openFamilySyscalls = map[string]bool{"open": true, "openat": true, "openat2": true, "creat": true}

// isOpenFamilySymbol reports whether sym is the kernel entry of an open-family
// syscall on a table this tracer hooks: __x64_sys_*, __arm64_sys_*,
// __ia32_sys_* and __ia32_compat_sys_* (the ia32 table's open and openat).
func isOpenFamilySymbol(sym string) bool {
	for _, prefix := range []string{"__x64_sys_", "__arm64_sys_", "__ia32_sys_", "__ia32_compat_sys_"} {
		if name, ok := strings.CutPrefix(sym, prefix); ok {
			return openFamilySyscalls[name]
		}
	}
	return false
}
