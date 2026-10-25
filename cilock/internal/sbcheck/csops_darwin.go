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

//go:build darwin

package sbcheck

import (
	"encoding/hex"
	"errors"
	"unsafe"

	"golang.org/x/sys/unix"
)

// csops operations (xnu bsd/sys/codesign.h) and the status bit the node
// requires of a live image.
const (
	csOpsStatus = 0
	csOpsCDHash = 5

	// CSValid is CS_VALID: the kernel has not invalidated the running image.
	CSValid = 0x1
)

// ProcessCDHash is csops(pid, CS_OPS_CDHASH): the cdhash of the image pid
// is running now, lowercase hex, which is what CDHash and ImageCDHash
// compute from the file. csops is syscall 169, which a CGO_ENABLED=0 binary
// can make; a dead pid answers ESRCH (macos-es-observer.md section 13.4).
func ProcessCDHash(pid int) (string, error) {
	var b [20]byte
	if err := csops(pid, csOpsCDHash, unsafe.Pointer(&b[0]), len(b)); err != nil { // #nosec G103 -- csops fills b, 20 bytes
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// ProcessStatus is csops(pid, CS_OPS_STATUS): the running image's code
// signing flags (CSValid, CSAdhoc, CSRuntime).
func ProcessStatus(pid int) (uint32, error) {
	var s uint32
	if err := csops(pid, csOpsStatus, unsafe.Pointer(&s), 4); err != nil { // #nosec G103 -- csops fills s, 4 bytes
		return 0, err
	}
	return s, nil
}

// csops refuses pid 0, which the kernel reads as the caller itself.
func csops(pid int, op uintptr, buf unsafe.Pointer, n int) error {
	if pid < 1 {
		return errors.New("csops: want a pid >= 1")
	}
	// #nosec G103 G115 -- buf is n bytes the caller owns; pid >= 1 fits a uintptr
	if _, _, e := unix.Syscall6(unix.SYS_CSOPS, uintptr(pid), op, uintptr(buf), uintptr(n), 0, 0); e != 0 {
		return e
	}
	return nil
}
