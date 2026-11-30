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

//go:build linux && !amd64 && !arm64

package commandrun

// No ptrace lookup handlers on this architecture: the numbers are above any
// syscall number, so the cases never match, and the trace claims no lookups
// (coverage.lookups is absent, so ProjectReadSet keeps its gaps).
const lookupSyscallsSupported = false

const (
	sysStat = 1<<34 + iota
	sysLstat
	sysAccess
	sysReadlink
	sysGetdents
	sysNewfstatat
	sysStatx
	sysFaccessat
	sysFaccessat2
	sysReadlinkat
	sysGetdents64
	sysVfork
	sysFork
)

// No handlers here, so the offsets are never read.
const (
	statModeOff = 0
	statSizeOff = 0
	statBufLen  = 1
)
