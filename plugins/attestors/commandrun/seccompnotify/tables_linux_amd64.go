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

func nativeABI() abi {
	return abi{audit: unix.AUDIT_ARCH_X86_64, x32: true, trap: append(commonTrap(),
		// golang.org/x/sys/unix zsysnum_linux_amd64.go: SYS_NEWFSTATAT = 262.
		syscallEntry{"newfstatat", unix.SYS_NEWFSTATAT},
		// Legacy path syscalls that arm64 never had.
		syscallEntry{"open", unix.SYS_OPEN},
		syscallEntry{"creat", unix.SYS_CREAT},
		syscallEntry{"stat", unix.SYS_STAT},
		syscallEntry{"lstat", unix.SYS_LSTAT},
		syscallEntry{"access", unix.SYS_ACCESS},
		syscallEntry{"readlink", unix.SYS_READLINK},
		syscallEntry{"getdents", unix.SYS_GETDENTS},
	)}
}
