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

//go:build linux

package commandrun

import (
	"os"

	"golang.org/x/sys/unix"
)

// The tracer's reads of a tracee's descriptors through /proc: a stat of
// /proc/<pid>/fd/<n> (what the descriptor names), a readlink of it (its
// name), and a read of /proc/<pid>/fdinfo/<n> (its flags, mount and inode).
// Each can fail: the descriptor closed, the task exited, procfs mounted
// with hidepid. A failure must leave the trace with a gap, never with the
// descriptor taken as harmless. procFault lets a test fail any of them.
const (
	procOpStat     = "stat"
	procOpReadlink = "readlink"
	procOpFdinfo   = "fdinfo"
)

// procFault, when a test sets it, is asked before each of those reads; a
// non-nil error is returned in place of the read. Always nil in production.
var procFault func(op, path string) error

func procInjected(op, path string) error {
	if f := procFault; f != nil {
		return f(op, path)
	}
	return nil
}

// procStat is unix.Stat of a /proc descriptor entry.
func procStat(path string, st *unix.Stat_t) error {
	if err := procInjected(procOpStat, path); err != nil {
		return err
	}
	return unix.Stat(path, st)
}

// procOSStat is os.Stat of a /proc descriptor entry.
func procOSStat(path string) (os.FileInfo, error) {
	if err := procInjected(procOpStat, path); err != nil {
		return nil, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	return os.Stat(path)
}

// procReadlink is os.Readlink of a /proc descriptor entry.
func procReadlink(path string) (string, error) {
	if err := procInjected(procOpReadlink, path); err != nil {
		return "", &os.PathError{Op: "readlink", Path: path, Err: err}
	}
	return os.Readlink(path)
}

// procReadFdinfo reads a /proc/<pid>/fdinfo/<n> entry.
func procReadFdinfo(path string) ([]byte, error) {
	if err := procInjected(procOpFdinfo, path); err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.ReadFile(path) //nolint:gosec // G304: a /proc fdinfo entry the tracer built
}
