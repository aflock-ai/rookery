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

package cirun

import "golang.org/x/sys/unix"

// procTable reads every process's parent and group from the kern.proc.all
// sysctl and its session from getsid(2): the sysctl's session field is a
// kernel address, not an id. A process that exits during the read is left
// out.
func procTable() map[int]proc {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil
	}
	out := make(map[int]proc, len(procs))
	for i := range procs {
		pid := int(procs[i].Proc.P_pid)
		if pid <= 0 {
			continue
		}
		sid, err := unix.Getsid(pid)
		if err != nil {
			continue
		}
		out[pid] = proc{ppid: int(procs[i].Eproc.Ppid), pgid: int(procs[i].Eproc.Pgid), sid: sid}
	}
	return out
}
