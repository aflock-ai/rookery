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
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The filter belongs to a thread and is inherited across fork and exec, so the
// command starts through a re-exec of this binary (from init, so any importer
// can be the shim): it installs the filter on its thread, sends the listener
// to the parent over a socketpair, and execs the command from that thread.
const (
	shimEnv = "CILOCK_SN_SHIM"
	shimFD  = 3 // the shim's end of the socketpair (ExtraFiles[0])
)

// shimArg0 is argv[0] of the re-exec; the variable alone must not make a shim.
const shimArg0 = "sn-shim"

func init() {
	if os.Getenv(shimEnv) == "1" && len(os.Args) > 0 && os.Args[0] == shimArg0 {
		runShim()
	}
}

// runShim never returns: it execs the command or exits 126 after telling the
// parent why the filter could not be installed.
func runShim() {
	runtime.LockOSThread() // the filter and the exec must share one thread
	if len(os.Args) < 3 {
		shimDie("shim: need the command path and argv")
	}
	path, argv := os.Args[1], os.Args[2:]
	_ = os.Unsetenv(shimEnv)
	prog, err := Filter()
	if err != nil {
		shimDie(err.Error())
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		shimDie("prctl(NO_NEW_PRIVS): " + err.Error())
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	fd, _, e := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_NEW_LISTENER, uintptr(unsafe.Pointer(&fprog)))
	if e != 0 {
		shimDie("seccomp(SET_MODE_FILTER, NEW_LISTENER): " + e.Error())
	}
	// No trapped syscall happens before the exec, so the parent need not be serving yet.
	if err := unix.Sendmsg(shimFD, []byte{0}, unix.UnixRights(int(fd)), nil, 0); err != nil {
		shimDie("send listener: " + err.Error())
	}
	_ = unix.Close(int(fd))
	_ = unix.Close(shimFD)
	err = unix.Exec(path, argv, os.Environ())
	fmt.Fprintf(os.Stderr, "exec %s: %v\n", path, err)
	os.Exit(127)
}

// shimDie tells the parent why (no fd attached means unavailable) and exits 126.
func shimDie(msg string) {
	_, _ = unix.Write(shimFD, []byte("E"+msg))
	os.Exit(126)
}
