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

//go:build linux

package filecap

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// atSecure is AT_SECURE in the auxiliary vector (linux/auxvec.h).
const atSecure = 23

type linuxKernel struct{}

func osKernel() kernel { return linuxKernel{} }

func (linuxKernel) secure() (bool, error) {
	av, err := unix.Auxv()
	if err != nil {
		return false, err
	}
	for _, kv := range av {
		if kv[0] == atSecure {
			return kv[1] != 0, nil
		}
	}
	return false, errors.New("no AT_SECURE entry in the auxiliary vector")
}

func (linuxKernel) ids() (int, int, int, int) {
	return unix.Getuid(), unix.Geteuid(), unix.Getgid(), unix.Getegid()
}

func (linuxKernel) tid() int { return unix.Gettid() }

func (linuxKernel) thread() (caps, error) {
	b, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		return caps{}, err
	}
	return parseStatus(string(b))
}

func capData(prm, eff, inh uint64) (*unix.CapUserHeader, *[2]unix.CapUserData) {
	hdr := &unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := &[2]unix.CapUserData{
		{Effective: lo32(eff), Permitted: lo32(prm), Inheritable: lo32(inh)},
		{Effective: lo32(eff >> 32), Permitted: lo32(prm >> 32), Inheritable: lo32(inh >> 32)},
	}
	return hdr, data
}

// lo32 is the low 32 bits of v: capset takes each 64-bit set as two words.
func lo32(v uint64) uint32 {
	return uint32(v & 0xffffffff) //nolint:gosec // G115: masked to 32 bits first
}

func (linuxKernel) setThread(prm, eff, inh uint64) error {
	hdr, data := capData(prm, eff, inh)
	return unix.Capset(hdr, &data[0])
}

// allThreads runs one syscall on every thread of the process
// (syscall.AllThreadsSyscall6). It is unavailable when cgo is linked, and
// then returns ENOTSUP: the caller's drop fails closed.
// Arguments past those given are zero, as prctl requires of the unused ones.
func allThreads(trap uintptr, args ...uintptr) error {
	var a [6]uintptr
	copy(a[:], args)
	_, _, e := syscall.AllThreadsSyscall6(trap, a[0], a[1], a[2], a[3], a[4], a[5])
	if e != 0 {
		return e
	}
	return nil
}

func (linuxKernel) allSet(prm, eff, inh uint64) error {
	hdr, data := capData(prm, eff, inh)
	// The conversions stay in the syscall's own argument list, where the
	// compiler keeps the referents alive and in place until it returns.
	_, _, e := syscall.AllThreadsSyscall6(unix.SYS_CAPSET,
		uintptr(unsafe.Pointer(hdr)), uintptr(unsafe.Pointer(&data[0])), 0, 0, 0, 0) //nolint:gosec // G103: capset(2) takes pointers
	if e != 0 {
		return e
	}
	return nil
}

func (linuxKernel) allDropBounding(c int) error {
	err := allThreads(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, uintptr(c)) //nolint:gosec // G115: 0..63
	if errors.Is(err, unix.EINVAL) {
		return nil // past this kernel's last capability
	}
	return err
}

func (linuxKernel) allClearAmbient() error {
	err := allThreads(unix.SYS_PRCTL, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL)
	if errors.Is(err, unix.EINVAL) {
		return nil // a kernel before 4.3 has no ambient set
	}
	return err
}

func (linuxKernel) allNoNewPrivs() error {
	return allThreads(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1)
}

// tasks reads /proc/self/task/<tid>/status for every thread. A thread that
// exits between the listing and the read is skipped; any other failure fails.
func (linuxKernel) tasks() ([]caps, error) {
	ents, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return nil, err
	}
	out := make([]caps, 0, len(ents))
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/self/task/" + e.Name() + "/status")
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			return nil, err
		}
		c, err := parseStatus(string(b))
		if err != nil {
			return nil, fmt.Errorf("thread %s: %w", e.Name(), err)
		}
		out = append(out, c)
	}
	return out, nil
}

// lastCap is /proc/sys/kernel/cap_last_cap, 63 when unreadable: a drop past
// the last capability is EINVAL, which allDropBounding ignores.
func (linuxKernel) lastCap() int {
	b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return 63
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n < 0 || n > 63 {
		return 63
	}
	return n
}
