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

//go:build unix

// jade:ring local

package policy

import (
	"runtime"
	"strconv"
	"syscall"
)

// runnerPeakRSS is this process's peak resident set, from getrusage. Maxrss is
// KiB on Linux and bytes on darwin.
func runnerPeakRSS() string {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	if runtime.GOOS == "darwin" {
		return strconv.FormatUint(uint64(ru.Maxrss)>>20, 10) + "MiB"
	}
	return strconv.FormatUint(uint64(ru.Maxrss)>>10, 10) + "MiB"
}
