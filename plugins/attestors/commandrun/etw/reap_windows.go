//go:build windows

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

package etw

import (
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// reapAbandoned stops every running session named prefix+pid whose pid is no
// longer a running process. It is best effort: a session it cannot stop is
// left, and Start's own error says when the host has no slot.
func reapAbandoned(prefix string) {
	reapStaleControlSecurity()
	const maxSessions = 64
	const nameRoom = 2 * 1024
	size := int(unsafe.Sizeof(eventTraceProperties{})) + 2*nameRoom
	bufs := make([][]byte, maxSessions)
	ptrs := make([]*eventTraceProperties, maxSessions)
	for i := range bufs {
		bufs[i] = make([]byte, size)
		p := (*eventTraceProperties)(unsafe.Pointer(&bufs[i][0]))
		p.Wnode.BufferSize = uint32(size)
		p.LoggerNameOffset = uint32(unsafe.Sizeof(eventTraceProperties{}))
		ptrs[i] = p
	}
	var n uint32
	if r, _, _ := procQueryAll.Call(uintptr(unsafe.Pointer(&ptrs[0])), maxSessions, uintptr(unsafe.Pointer(&n))); r != 0 {
		return
	}
	for i := 0; i < int(n) && i < maxSessions; i++ {
		off := ptrs[i].LoggerNameOffset
		if int(off) >= size {
			continue
		}
		name := windows.UTF16PtrToString((*uint16)(unsafe.Pointer(&bufs[i][off])))
		rest, ok := strings.CutPrefix(name, prefix)
		if !ok {
			continue
		}
		pidText, _, _ := strings.Cut(rest, "-") // prefix + pid + "-" + a per-run number
		pid, err := strconv.ParseUint(pidText, 10, 32)
		if err != nil || processRunning(uint32(pid)) {
			continue
		}
		np, err := windows.UTF16PtrFromString(name)
		if err != nil {
			continue
		}
		_, _, _ = procControlTrace.Call(0, uintptr(unsafe.Pointer(np)), uintptr(unsafe.Pointer(&bufs[i][0])), controlStop)
	}
}

func processRunning(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err == windows.ERROR_ACCESS_DENIED // it exists, we may not look
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return true
	}
	return code == 259 // STILL_ACTIVE
}
