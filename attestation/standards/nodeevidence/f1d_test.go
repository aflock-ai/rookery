// jade:ring local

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

package nodeevidence

import (
	"fmt"
	"testing"
)

// freshBase is maskBase (the agent's /run is the profile's fresh tmpfs, dev
// 0:51) read back as v6: each row's fstype and every host dev.
func freshBase(mut func(*MountsV6)) Mounts {
	m := maskBase()
	v6 := MountsV6{Status: m.Status, Source: m.Source, PID: m.PID, HostCover: m.HostCover, DeniedReal: m.DeniedReal,
		HostDevs: []string{"0:22", "0:29", "0:30", "259:1"}}
	fs := map[string]string{"259:1": "ext4", "0:51": "tmpfs", "0:29": "tmpfs", "0:30": "tmpfs", "0:4": "nsfs"}
	for _, a := range m.Agent {
		v6.Agent = append(v6.Agent, AgentMountV6{ID: a.ID, Parent: a.Parent, Dev: a.Dev, Root: a.Root, Point: a.Point, FSType: fs[a.Dev]})
	}
	if mut != nil {
		mut(&v6)
	}
	return LaunchBoundaryV6{Mounts: v6}.shared().Mounts
}

func runRow(m *MountsV6) *AgentMountV6 {
	for i := range m.Agent {
		if m.Agent[i].Point == "/run" {
			return &m.Agent[i]
		}
	}
	panic("no /run row")
}

func TestF1dCreditsTheFreshRun(t *testing.T) {
	if bad := maskedAll(t, freshBase(nil)); len(bad) != 0 {
		t.Fatalf("a v6 table with a fresh /run tmpfs: %v", bad)
	}
}

// Each case is what the rows of a /run that is not the profile's fresh tmpfs,
// or a table that cannot prove it, would show.
func TestF1dRefuses(t *testing.T) {
	for name, m := range map[string]Mounts{
		"a v4 table":                      maskBase(),
		"the host /dev/shm bound at /run": freshBase(func(m *MountsV6) { runRow(m).Dev = "0:30" }),
		"the host /run bound at /run":     freshBase(func(m *MountsV6) { runRow(m).Dev = "0:29" }),
		"a populated ext4 at /run":        freshBase(func(m *MountsV6) { runRow(m).FSType = "ext4" }),
		"an overlay at /run":              freshBase(func(m *MountsV6) { runRow(m).FSType = "overlay" }),
		"no host devs":                    freshBase(func(m *MountsV6) { m.HostDevs = nil }),
		"host devs that miss the host /run": freshBase(func(m *MountsV6) {
			m.HostDevs = []string{"0:22", "259:1"}
		}),
		"a repeated host dev": freshBase(func(m *MountsV6) { m.HostDevs = append(m.HostDevs, "259:1") }),
		"host devs over the cap": freshBase(func(m *MountsV6) {
			for i := range MaxHostDevs {
				m.HostDevs = append(m.HostDevs, fmt.Sprintf("7:%d", 100+i))
			}
		}),
	} {
		bad := maskedAll(t, m)
		if len(bad) != len(RequiredDeniedPaths)-1 { // /var/run/docker.sock shares /run/docker.sock's real path
			t.Errorf("%s: %d denied paths refused, want every one: %v", name, len(bad), bad)
		}
	}
}
