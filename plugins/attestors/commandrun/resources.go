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
	"os"
	"strconv"
	"strings"
	"time"
)

// V02Resources is `_meta.resources`: what the wrapped command cost, read from
// the kernel after it ended (docs/design/planned/compute-per-change.md, (a)).
// Additive under v0.2. Display only: no policy reads it, and the signer could
// write anything here, so it is a claim and not a control.
//
// A figure that was not measured is absent and its dotted name is a key of
// Unavailable; it never reads as zero.
type V02Resources struct {
	V int `json:"v"`
	// Source is how Child was read: "wait4" when c.Wait reaped the command
	// (its own rusage, every descendant it waited for, nothing else cilock
	// ran), "children-delta" when the ptrace tracer reaped it and the figure
	// is cilock's RUSAGE_CHILDREN after minus before.
	Source string `json:"source,omitempty"`
	// WallMs is from just before the command's start to just after its end.
	WallMs uint64     `json:"wallMs"`
	Child  *V02Rusage `json:"child,omitempty"`
	// LauncherRSSBytes is cilock's own peak RSS before the fork. The kernel
	// seeds a child's ru_maxrss with its parent's RSS at fork, so a
	// child.maxRssBytes near this figure is a floor, not the command's peak.
	LauncherRSSBytes uint64            `json:"launcherRssBytes,omitempty"`
	Self             *V02CPU           `json:"self,omitempty"`
	Machine          *V02Machine       `json:"machine,omitempty"`
	Unavailable      map[string]string `json:"unavailable,omitempty"`
}

// V02Rusage is the command's rusage. Times are microseconds and memory is
// bytes. MaxRSSBytes is the largest single process, not the tree's peak.
type V02Rusage struct {
	UserUs      uint64  `json:"userUs"`
	SysUs       uint64  `json:"sysUs"`
	MaxRSSBytes uint64  `json:"maxRssBytes,omitempty"`
	MinFlt      uint64  `json:"minFlt"`
	MajFlt      uint64  `json:"majFlt"`
	InBlock     *uint64 `json:"inBlock,omitempty"`
	OutBlock    *uint64 `json:"outBlock,omitempty"`
	Nvcsw       uint64  `json:"nvcsw"`
	Nivcsw      uint64  `json:"nivcsw"`
}

// V02CPU is cilock's own CPU over the run (hashing, tracing, fanotify).
type V02CPU struct {
	UserUs uint64 `json:"userUs"`
	SysUs  uint64 `json:"sysUs"`
}

// V02Machine is the size of the machine the command ran on, as the signer
// read it. Nothing in it names the host, a user or an address.
type V02Machine struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
	// CPUs is the scheduling affinity count: what the command could run on.
	CPUs            int    `json:"cpus,omitempty"`
	MemTotalBytes   uint64 `json:"memTotalBytes,omitempty"`
	CPUModel        string `json:"cpuModel,omitempty"`
	CgroupCPUMax    string `json:"cgroupCpuMax,omitempty"`
	CgroupMemoryMax string `json:"cgroupMemoryMax,omitempty"`
}

const (
	resourceSourceWait4         = "wait4"
	resourceSourceChildrenDelta = "children-delta"
)

// rusage is the portable copy of a syscall.Rusage: times in microseconds,
// MaxRSS in the OS's own unit (resourceProbe.maxRSSUnit converts it).
type rusage struct {
	UserUs, SysUs, MaxRSS, MinFlt, MajFlt, InBlock, OutBlock, Nvcsw, Nivcsw uint64
}

// resourceProbe is what was read just before the command started.
type resourceProbe struct {
	started     time.Time
	osName      string
	maxRSSUnit  uint64
	unsupported bool
	children    *rusage // RUSAGE_CHILDREN before; nil when unreadable
	self        *rusage // RUSAGE_SELF before; nil when unreadable
	launcherRSS uint64  // bytes; 0 when unreadable
	machine     *V02Machine
	unavailable map[string]string

	armed         bool      // arm ran: the command was about to start
	begun         bool      // begin ran: the command started
	ended         time.Time // stop ran: the command had been reaped
	childrenAfter *rusage
	selfAfter     *rusage
}

// newResourceProbe reads the machine; nothing about the command yet.
func newResourceProbe() *resourceProbe {
	p := &resourceProbe{unavailable: map[string]string{}}
	p.platform()
	return p
}

// arm is called immediately before the command starts. Nil-safe, as are
// stop and result, so a caller of runCmd without Attest needs no probe.
func (p *resourceProbe) arm() {
	if p == nil {
		return
	}
	p.armed = true
	if !p.unsupported {
		p.children = readRusage(rusageChildren)
		p.self = readRusage(rusageSelf)
		p.launcherRSS = readLauncherRSS()
	}
	p.started = time.Now()
}

// begin is called once the command has started. A command that never
// started (a missing executable, a refused start) has no record.
func (p *resourceProbe) begin() {
	if p != nil && p.armed {
		p.begun = true
	}
}

// stop is called as soon as the command has been reaped, before cilock's
// own post-processing, so the wall, the children figure and cilock's own CPU
// cover the same interval.
func (p *resourceProbe) stop() {
	if p == nil || !p.armed || !p.ended.IsZero() {
		return
	}
	p.ended = time.Now()
	if !p.unsupported {
		p.childrenAfter = readRusage(rusageChildren)
		p.selfAfter = readRusage(rusageSelf)
	}
}

// result is the record, or nil when the command never started. ps is the
// command's wait status when c.Wait reaped it, nil when the tracer did.
func (p *resourceProbe) result(ps *os.ProcessState) *V02Resources {
	if p == nil || !p.begun {
		return nil
	}
	p.stop()
	var wait *rusage
	if !p.unsupported {
		wait = waitRusage(ps)
	}
	return p.finish(p.ended, wait, p.childrenAfter, p.selfAfter)
}

// finish builds the record. wait is the reaped command's rusage when c.Wait
// reaped it, else nil; children and self are the after-reads, nil when
// unreadable.
func (p resourceProbe) finish(end time.Time, wait, children, self *rusage) *V02Resources {
	r := &V02Resources{V: 1, LauncherRSSBytes: p.launcherRSS, Machine: p.machine, Unavailable: map[string]string{}}
	for k, v := range p.unavailable {
		r.Unavailable[k] = v
	}
	if d := end.Sub(p.started); d > 0 {
		r.WallMs = uint64(d.Milliseconds())
	}
	switch {
	case p.unsupported:
		r.Unavailable["child"] = "unsupported platform"
	case wait != nil:
		r.Source = resourceSourceWait4
		r.Child = p.toWire(*wait)
		r.Child.MaxRSSBytes = wait.MaxRSS * p.maxRSSUnit
	case children != nil && p.children != nil:
		// ru_maxrss of RUSAGE_CHILDREN is a high-water mark over every child
		// cilock ever waited for, so a difference of two says nothing.
		r.Source = resourceSourceChildrenDelta
		r.Child = p.toWire(children.minus(*p.children))
		r.Unavailable["child.maxRssBytes"] = "children-delta: a peak does not subtract"
	default:
		r.Unavailable["child"] = "no wait status and RUSAGE_CHILDREN not read"
	}
	if r.Child != nil && p.osName != "linux" {
		r.Unavailable["child.inBlock"] = "block I/O is counted differently off linux"
		r.Unavailable["child.outBlock"] = "block I/O is counted differently off linux"
	}
	if self != nil && p.self != nil {
		d := self.minus(*p.self)
		r.Self = &V02CPU{UserUs: d.UserUs, SysUs: d.SysUs}
	} else if !p.unsupported {
		r.Unavailable["self"] = "RUSAGE_SELF not read"
	}
	if p.launcherRSS == 0 && !p.unsupported {
		if _, named := r.Unavailable["launcherRssBytes"]; !named {
			r.Unavailable["launcherRssBytes"] = "not read"
		}
	}
	if len(r.Unavailable) == 0 {
		r.Unavailable = nil
	}
	return r
}

func (p resourceProbe) toWire(u rusage) *V02Rusage {
	w := &V02Rusage{UserUs: u.UserUs, SysUs: u.SysUs, MinFlt: u.MinFlt, MajFlt: u.MajFlt, Nvcsw: u.Nvcsw, Nivcsw: u.Nivcsw}
	if p.osName == "linux" {
		in, out := u.InBlock, u.OutBlock
		w.InBlock, w.OutBlock = &in, &out
	}
	return w
}

// minus subtracts field by field; a counter that went backwards (it cannot)
// reads 0 rather than wrapping.
func (u rusage) minus(b rusage) rusage {
	sub := func(a, b uint64) uint64 {
		if a < b {
			return 0
		}
		return a - b
	}
	return rusage{
		UserUs: sub(u.UserUs, b.UserUs), SysUs: sub(u.SysUs, b.SysUs), MaxRSS: sub(u.MaxRSS, b.MaxRSS),
		MinFlt: sub(u.MinFlt, b.MinFlt), MajFlt: sub(u.MajFlt, b.MajFlt),
		InBlock: sub(u.InBlock, b.InBlock), OutBlock: sub(u.OutBlock, b.OutBlock),
		Nvcsw: sub(u.Nvcsw, b.Nvcsw), Nivcsw: sub(u.Nivcsw, b.Nivcsw),
	}
}

// collectMachine reads the machine's size from src, through the same reads
// as _meta.host (hostCollector.cpu, .cgroup) plus MemTotal. What it cannot
// read is named in unavailable under "machine.".
func collectMachine(src hostSource, goos, goarch string, unavailable map[string]string) *V02Machine {
	m := &V02Machine{OS: goos, Arch: goarch}
	if !src.linux {
		return m
	}
	h := &V02Host{Unreadable: map[string]string{}}
	c := hostCollector{src: src, h: h}
	c.cpu()
	c.cgroup()
	m.CPUs, m.CPUModel = h.CPU.Affinity, h.CPU.Model
	m.CgroupCPUMax, m.CgroupMemoryMax = h.Cgroup.CPUMax, h.Cgroup.MemoryMax
	for k, why := range map[string]string{"cpu.affinity": "cpus", "cpu.model": "cpuModel",
		"cgroup.path": "cgroup", "cgroup.cpuMax": "cgroupCpuMax", "cgroup.memoryMax": "cgroupMemoryMax"} {
		if v, ok := h.Unreadable[k]; ok {
			unavailable["machine."+why] = v
		}
	}
	if b, err := src.readFile("/proc/meminfo"); err != nil {
		unavailable["machine.memTotalBytes"] = errnoText(err)
	} else if kb, ok := meminfoKB(string(b), "MemTotal"); ok {
		m.MemTotalBytes = kb * 1024
	} else {
		unavailable["machine.memTotalBytes"] = "no MemTotal line"
	}
	return m
}

// meminfoKB reads "<key>: <n> kB" from /proc/meminfo or /proc/self/status.
func meminfoKB(s, key string) (uint64, bool) {
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok || k != key {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
		return n, err == nil
	}
	return 0, false
}
