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

package seccompnotify

import "golang.org/x/sys/unix"

// arm64 has no legacy open, stat, access, readlink or getdents: only the *at
// forms exist, so the common table plus newfstatat is the whole table.
func nativeABI() abi {
	return abi{audit: unix.AUDIT_ARCH_AARCH64, trap: append(commonTrap(),
		// golang.org/x/sys/unix zsysnum_linux_arm64.go: SYS_NEWFSTATAT = 79.
		// Syscall numbers differ per architecture, so each table names its own.
		syscallEntry{"newfstatat", unix.SYS_NEWFSTATAT},
	)}
}
