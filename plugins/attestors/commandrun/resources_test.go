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

package commandrun

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

// The wait4 figures are the reaped command's own: microseconds for time, and
// bytes for memory whatever unit the OS reports ru_maxrss in (KiB on Linux,
// bytes on macOS), so the wire never carries a unit to guess.
func TestResourcesFromWaitConvertsUnitsPerOS(t *testing.T) {
	ru := rusage{UserUs: 1_500_000, SysUs: 250_000, MaxRSS: 2048, MinFlt: 7, MajFlt: 1, InBlock: 8, OutBlock: 16, Nvcsw: 3, Nivcsw: 4}
	for _, tc := range []struct {
		goos   string
		unit   uint64
		wantRS uint64
		block  bool
	}{
		{"linux", 1024, 2048 * 1024, true},
		{"darwin", 1, 2048, false},
	} {
		t.Run(tc.goos, func(t *testing.T) {
			p := resourceProbe{started: time.Unix(100, 0), osName: tc.goos, maxRSSUnit: tc.unit, launcherRSS: 4096}
			r := p.finish(time.Unix(102, 500_000_000), &ru, nil, nil)
			if r.Source != resourceSourceWait4 || r.WallMs != 2500 {
				t.Fatalf("source %q wall %d", r.Source, r.WallMs)
			}
			c := r.Child
			if c == nil || c.UserUs != 1_500_000 || c.SysUs != 250_000 || c.MaxRSSBytes != tc.wantRS || c.MajFlt != 1 || c.Nivcsw != 4 {
				t.Fatalf("child = %+v", c)
			}
			if tc.block != (c.InBlock != nil && *c.InBlock == 8) {
				t.Errorf("inBlock = %v on %s", c.InBlock, tc.goos)
			}
			if !tc.block && r.Unavailable["child.inBlock"] == "" {
				t.Errorf("darwin block counts not named unavailable: %v", r.Unavailable)
			}
			if r.LauncherRSSBytes != 4096 {
				t.Errorf("launcherRssBytes = %d", r.LauncherRSSBytes)
			}
		})
	}
}

// Where the tracer reaped the root, the figures are RUSAGE_CHILDREN after
// minus before. The sums subtract; ru_maxrss is a high-water mark over every
// child cilock ever waited for, so it is absent and says why, never a
// difference of two peaks.
func TestResourcesChildrenDeltaDropsThePeak(t *testing.T) {
	before := rusage{UserUs: 100, SysUs: 10, MaxRSS: 900, MinFlt: 5, Nvcsw: 1}
	after := rusage{UserUs: 2_100, SysUs: 60, MaxRSS: 900, MinFlt: 9, Nvcsw: 4}
	p := resourceProbe{started: time.Unix(0, 0), osName: "linux", maxRSSUnit: 1024, children: &before}
	r := p.finish(time.Unix(1, 0), nil, &after, nil)
	if r.Source != resourceSourceChildrenDelta {
		t.Fatalf("source = %q", r.Source)
	}
	if c := r.Child; c == nil || c.UserUs != 2_000 || c.SysUs != 50 || c.MinFlt != 4 || c.Nvcsw != 3 || c.MaxRSSBytes != 0 {
		t.Fatalf("child = %+v", r.Child)
	}
	if r.Unavailable["child.maxRssBytes"] == "" {
		t.Errorf("the dropped peak is not named: %v", r.Unavailable)
	}
	b, _ := json.Marshal(r.Child)
	if strings.Contains(string(b), `"maxRssBytes"`) {
		t.Errorf("a delta run carries a peak: %s", b)
	}
}

// Nothing to read is absent and named, never zero: no wait status and no
// children figures leave child out entirely.
func TestResourcesUnmeasuredChildIsAbsentNeverZero(t *testing.T) {
	p := resourceProbe{started: time.Unix(0, 0), osName: "windows", unsupported: true}
	r := p.finish(time.Unix(0, 1e6), nil, nil, nil)
	if r.Child != nil || r.Unavailable["child"] != "unsupported platform" {
		t.Fatalf("resources = %+v", r)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), `"child":{`) {
		t.Errorf("an unmeasured child is on the wire: %s", b)
	}
}

// The machine record comes from the same reads as _meta.host plus MemTotal,
// and a field it cannot read is absent and named.
func TestMachineRecordReadsSizeAndNamesWhatItCannotRead(t *testing.T) {
	src := fakeHost(map[string]any{
		"/proc/cpuinfo":     "processor\t: 0\nmodel name\t: AMD EPYC 9254 24-Core Processor\nflags\t: fpu\n",
		"/proc/meminfo":     "MemTotal:       395829012 kB\nMemFree:        1 kB\n",
		"/proc/self/cgroup": "0::/system.slice/mint.service\n",
		"/sys/fs/cgroup/system.slice/mint.service/cpu.max":    "200000 100000\n",
		"/sys/fs/cgroup/system.slice/mint.service/memory.max": "max\n",
	}, nil)
	un := map[string]string{}
	m := collectMachine(src, "linux", "amd64", un)
	want := &V02Machine{OS: "linux", Arch: "amd64", CPUs: 16, MemTotalBytes: 395829012 * 1024,
		CPUModel: "AMD EPYC 9254 24-Core Processor", CgroupCPUMax: "200000 100000", CgroupMemoryMax: "max"}
	if !reflect.DeepEqual(m, want) {
		t.Fatalf("machine = %+v\nwant %+v (unavailable %v)", m, want, un)
	}

	un = map[string]string{}
	m = collectMachine(fakeHost(map[string]any{}, nil), "linux", "amd64", un)
	if m.MemTotalBytes != 0 || un["machine.memTotalBytes"] == "" || un["machine.cpuModel"] == "" || un["machine.cgroup"] == "" {
		t.Errorf("machine = %+v, unavailable %v", m, un)
	}

	// A limit cilock could not read is named, not silently dropped.
	un = map[string]string{}
	m = collectMachine(fakeHost(map[string]any{
		"/proc/self/cgroup":           "0::/mint\n",
		"/sys/fs/cgroup/mint/cpu.max": syscall.EACCES,
	}, nil), "linux", "amd64", un)
	if m.CgroupCPUMax != "" || un["machine.cgroupCpuMax"] == "" || un["machine.cgroupMemoryMax"] == "" {
		t.Errorf("machine = %+v, unavailable %v", m, un)
	}
}

// _meta.resources round-trips through the signed predicate, validates
// against Schema(), and is carried into a split trace's v0.3 skeleton.
func TestResourcesRoundTripValidateAndReachTheSkeleton(t *testing.T) {
	rc := New()
	rc.Cmd = []string{"make"}
	rc.Processes = []ProcessInfo{{ProcessID: 1, Program: "/usr/bin/make"}}
	p := resourceProbe{started: time.Unix(0, 0), osName: "linux", maxRSSUnit: 1024, launcherRSS: 1 << 20, self: &rusage{UserUs: 1}}
	rc.resources = p.finish(time.Unix(3, 0), &rusage{UserUs: 2_000_000, MaxRSS: 4096}, nil, &rusage{UserUs: 30, SysUs: 5})
	rc.resources.Machine = &V02Machine{OS: "linux", Arch: "amd64", CPUs: 48, MemTotalBytes: 1 << 30}

	body, err := json.Marshal(rc)
	if err != nil {
		t.Fatal(err)
	}
	back := New()
	if err := back.UnmarshalJSON(body); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.resources, rc.resources) {
		t.Fatalf("resources did not round-trip:\n got %+v\nwant %+v", back.resources, rc.resources)
	}
	if rc.resources.Self == nil || rc.resources.Self.UserUs != 29 || rc.resources.Self.SysUs != 5 {
		t.Errorf("self = %+v", rc.resources.Self)
	}

	raw, err := json.Marshal(New().Schema())
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("s.json", bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	schema, err := c.Compile("s.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(doc); err != nil {
		t.Errorf("a predicate with _meta.resources does not validate: %v", err)
	}

	skel := skeletonBuild(rc.ToV02(), body, skeletonNext)
	if skel.Meta.Resources == nil || skel.Meta.Resources.Child.UserUs != 2_000_000 {
		t.Errorf("the v0.3 skeleton lost _meta.resources: %+v", skel.Meta.Resources)
	}

	if b, _ := json.Marshal(New()); strings.Contains(string(b), `"resources"`) {
		t.Errorf("a run that never started carries resources: %s", b)
	}
}
