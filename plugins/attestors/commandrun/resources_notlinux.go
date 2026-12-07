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

//go:build !linux

package commandrun

import "runtime"

// platform off Linux: macOS reports ru_maxrss in bytes; elsewhere there is
// no getrusage (resources_other.go). There is no /proc, so the machine's
// memory and CPU model are not read yet.
func (p *resourceProbe) platform() {
	p.osName, p.maxRSSUnit = runtime.GOOS, 1
	p.unsupported = runtime.GOOS != "darwin"
	p.machine = &V02Machine{OS: runtime.GOOS, Arch: runtime.GOARCH, CPUs: runtime.NumCPU()}
	p.unavailable["machine.memTotalBytes"] = "not read off linux"
	p.unavailable["machine.cpuModel"] = "not read off linux"
}

// readLauncherRSS is cilock's own ru_maxrss (bytes on macOS); 0 where unread.
func readLauncherRSS() uint64 {
	if ru := readRusage(rusageSelf); ru != nil {
		return ru.MaxRSS
	}
	return 0
}
