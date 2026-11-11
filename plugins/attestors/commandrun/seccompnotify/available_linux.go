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

import (
	"fmt"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Floor is the oldest kernel the recorder runs on: SECCOMP_USER_NOTIF_FLAG_CONTINUE
// arrived in 5.5. Without it a notified syscall cannot be handed back to the
// kernel to run, so below the floor the test cache uses its declared key.
const (
	floorMajor = 5
	floorMinor = 5
)

// kernelAtLeast reports whether a uname release such as "5.15.0-1-generic" or
// "6.1.0" is at least major.minor. A release it cannot parse is not at least
// anything: the caller falls back to the declared key.
func kernelAtLeast(release string, major, minor int) bool {
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return false
	}
	ma, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	mi, err := strconv.Atoi(leadingDigits(parts[1]))
	if err != nil {
		return false
	}
	return ma > major || (ma == major && mi >= minor)
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

// Available reports whether the recorder can run here and, when it cannot, why.
// It does not install a filter (that would restrict the calling thread). A
// runtime that denies seccomp(2) installation only shows when the shim tries;
// the shim reports that as unavailable too.
func Available() (bool, string) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return false, fmt.Sprintf("uname: %v", err)
	}
	rel := unix.ByteSliceToString(u.Release[:])
	if !kernelAtLeast(rel, floorMajor, floorMinor) {
		return false, fmt.Sprintf("kernel %s is below %d.%d, which has no SECCOMP_USER_NOTIF_FLAG_CONTINUE", rel, floorMajor, floorMinor)
	}
	var sizes [3]uint16 // notif, notif_resp, data
	if _, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_NOTIF_SIZES, 0, uintptr(unsafe.Pointer(&sizes[0]))); e != 0 {
		return false, fmt.Sprintf("seccomp(SECCOMP_GET_NOTIF_SIZES): %v", e)
	}
	return true, ""
}
