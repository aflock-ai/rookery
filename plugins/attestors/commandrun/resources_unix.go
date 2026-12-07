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

//go:build linux || darwin

package commandrun

import (
	"os"
	"syscall"
)

const (
	rusageSelf     = syscall.RUSAGE_SELF
	rusageChildren = syscall.RUSAGE_CHILDREN
)

// readRusage is getrusage(who), nil when it fails.
func readRusage(who int) *rusage {
	var ru syscall.Rusage
	if err := syscall.Getrusage(who, &ru); err != nil {
		return nil
	}
	return fromSyscallRusage(&ru)
}

// waitRusage is the reaped command's rusage from its wait status.
func waitRusage(ps *os.ProcessState) *rusage {
	if ps == nil {
		return nil
	}
	ru, ok := ps.SysUsage().(*syscall.Rusage)
	if !ok || ru == nil {
		return nil
	}
	return fromSyscallRusage(ru)
}

func fromSyscallRusage(ru *syscall.Rusage) *rusage {
	nonneg := func(n int64) uint64 {
		if n < 0 {
			return 0
		}
		return uint64(n)
	}
	return &rusage{
		UserUs: nonneg(ru.Utime.Nano() / 1000), SysUs: nonneg(ru.Stime.Nano() / 1000),
		MaxRSS: nonneg(int64(ru.Maxrss)), MinFlt: nonneg(int64(ru.Minflt)), MajFlt: nonneg(int64(ru.Majflt)),
		InBlock: nonneg(int64(ru.Inblock)), OutBlock: nonneg(int64(ru.Oublock)),
		Nvcsw: nonneg(int64(ru.Nvcsw)), Nivcsw: nonneg(int64(ru.Nivcsw)),
	}
}
