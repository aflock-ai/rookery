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

import "golang.org/x/sys/unix"

// The set-id helper broker is implemented for amd64 and arm64 only; here a
// helper's exec is traced as any other.
func nativeSyscallABI(unix.PtraceRegs) bool { return false }

// nativeAuditArch matches no AUDIT_ARCH_ value: nothing is brokered here.
const nativeAuditArch = 0

func setSyscallExitGroup(int, unix.PtraceRegs, int) error { return unix.ENOSYS }
