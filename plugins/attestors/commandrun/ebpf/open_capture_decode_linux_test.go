// jade:ring local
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

package ebpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"testing"

	cebpf "github.com/cilium/ebpf"
)

// The kernel emits the openat record at its real length: the 120-byte fixed
// part plus the path up to its NUL.
func TestDecodeOpenatEventAcceptsRealLengthRecords(t *testing.T) {
	fixed := make([]byte, openatPathOff)
	binary.LittleEndian.PutUint32(fixed[0:], EVT_OPENAT)
	binary.LittleEndian.PutUint32(fixed[60:], 7) // fd
	decode := func(raw []byte) *OpenatEvent {
		t.Helper()
		ev, err := decodeOpenatEvent(raw)
		if err != nil {
			t.Fatalf("decode %d bytes: %v", len(raw), err)
		}
		return ev
	}
	if ev := decode(fixed); ev.FD != 7 || ev.Path != "" {
		t.Errorf("fixed part only: fd %d path %q", ev.FD, ev.Path)
	}
	short := append(append([]byte{}, fixed...), []byte("hello.txt\x00")...)
	if ev := decode(short); ev.Path != "hello.txt" {
		t.Errorf("short record path %q, want hello.txt", ev.Path)
	}
	noNul := append(append([]byte{}, fixed...), []byte("abc")...)
	if ev := decode(noNul); ev.Path != "abc" {
		t.Errorf("record without NUL path %q, want abc", ev.Path)
	}
	full := make([]byte, openatEventSize)
	copy(full, fixed)
	copy(full[openatPathOff:], "full\x00")
	if ev := decode(full); ev.Path != "full" {
		t.Errorf("full record path %q, want full", ev.Path)
	}
	if _, err := decodeOpenatEvent(fixed[:openatPathOff-1]); err == nil {
		t.Error("a record shorter than the fixed part decoded")
	}
}

// An exit-side miss is a lost open; an entry-side miss is listed and not
// counted, because the exit still emits from the registers. Before 5.12 the
// kernel keeps no count at all, and the programs are unmeasured.
func TestProbesMissedReadsRecursionMissesByExitSide(t *testing.T) {
	links := []openCaptureLink{
		{name: "fentry_openat_x64", sym: "__x64_sys_openat"},
		{name: "fexit_openat_x64", sym: "__x64_sys_openat", exit: true},
		{name: "fentry_openat2_x64", sym: "__x64_sys_openat2"},
		{name: "fexit_openat2_x64", sym: "__x64_sys_openat2", exit: true},
	}
	misses := map[string]uint64{"fentry_openat_x64": 3, "fexit_openat_x64": 5, "fexit_openat2_x64": 2}
	orig := programRecursionMisses
	programRecursionMisses = func(l openCaptureLink) (uint64, error) { return misses[l.name], nil }
	t.Cleanup(func() { programRecursionMisses = orig })
	origLink := probeMissedFromLinkInfo
	probeMissedFromLinkInfo = func() bool { return true }
	t.Cleanup(func() { probeMissedFromLinkInfo = origLink })

	c := &Consumer{openCapture: OpenCapture{Rank: openCaptureFexit}, openLinks: links, kver: kver66}
	m := c.ProbesMissed()
	if m.Missed != 7 {
		t.Errorf("Missed %d, want 7 (the two fexit counts)", m.Missed)
	}
	if m.By["exit:__x64_sys_openat"] != 5 || m.By["exit:__x64_sys_openat2"] != 2 || len(m.By) != 2 {
		t.Errorf("By %v", m.By)
	}
	if m.EntryMissesByProgram["entry:__x64_sys_openat"] != 3 || len(m.EntryMissesByProgram) != 1 {
		t.Errorf("EntryMissesByProgram %v, want only the openat fentry's 3", m.EntryMissesByProgram)
	}
	if m.ReturnsUnmeasured != 0 || m.EntriesUnmeasured != 0 {
		t.Errorf("unmeasured returns %d entries %d on a 6.6 kernel", m.ReturnsUnmeasured, m.EntriesUnmeasured)
	}

	old := &Consumer{openCapture: OpenCapture{Rank: openCaptureFexit}, openLinks: links, kver: kver510}
	m = old.ProbesMissed()
	if m.Missed != 0 || m.ReturnsUnmeasured != 2 || m.EntriesUnmeasured != 2 {
		t.Errorf("5.10: Missed %d returns-unmeasured %d entries-unmeasured %d, want 0/2/2", m.Missed, m.ReturnsUnmeasured, m.EntriesUnmeasured)
	}

	kret := &Consumer{openCapture: OpenCapture{Rank: openCaptureKretprobe}, openLinks: nil, kver: kver66}
	if m = kret.ProbesMissed(); m.Missed != 0 || m.ReturnsUnmeasured != 0 {
		t.Errorf("rank 3 with no kprobes: %+v", m)
	}
}

// A tracing program whose target the kernel lacks fails the whole collection
// load, so the programs the planner will not try must not be loaded either.
func TestPruneOpenCaptureFollowsThePlanner(t *testing.T) {
	spec := func() *cebpf.CollectionSpec {
		s := &cebpf.CollectionSpec{Programs: map[string]*cebpf.ProgramSpec{"kprobe_openat_x64": {}}}
		for _, p := range openCaptureProgramsFor("amd64") {
			s.Programs[p.fentry] = &cebpf.ProgramSpec{}
			s.Programs[p.fexit] = &cebpf.ProgramSpec{}
		}
		return s
	}
	has := func(s *cebpf.CollectionSpec, names ...string) bool {
		for _, n := range names {
			if _, ok := s.Programs[n]; !ok {
				return false
			}
		}
		return true
	}
	s := spec()
	pruneOpenCapture(s, "amd64", kver66, x86FuncArgs, "")
	if len(s.Programs) != 9 {
		t.Errorf("full BTF: %d programs left, want all 9", len(s.Programs))
	}
	noOpen := func(sym string) (int, bool) {
		if sym == "__x64_sys_open" {
			return 0, false
		}
		return x86FuncArgs(sym)
	}
	s = spec()
	pruneOpenCapture(s, "amd64", kver66, noOpen, "")
	if has(s, "fentry_open_x64") || has(s, "fexit_open_x64") || !has(s, "fentry_creat_x64", "fexit_openat_x64") {
		t.Errorf("open absent from BTF: programs %v", s.Programs)
	}
	s = spec()
	pruneOpenCapture(s, "amd64", kver54, x86FuncArgs, "")
	if len(s.Programs) != 1 {
		t.Errorf("5.4 (no trampoline): %d programs left, want only the kprobe", len(s.Programs))
	}
	noOpenat2 := func(sym string) (int, bool) {
		if sym == "__x64_sys_openat2" {
			return 0, false
		}
		return x86FuncArgs(sym)
	}
	s = spec()
	pruneOpenCapture(s, "amd64", kver66, noOpenat2, "")
	if len(s.Programs) != 1 {
		t.Errorf("required wrapper absent: %d programs left, want only the kprobe", len(s.Programs))
	}
}

// A wrapper absent from BTF is not a syscall absent from the kernel: rank 1
// leaves its kprobe pair attached; rank 2 sees every number and needs none.
func TestOpenCaptureCoversOnlyWhatTheRankHooks(t *testing.T) {
	fexit := OpenCapture{Rank: openCaptureFexit, Symbols: []string{"__x64_sys_openat", "__x64_sys_openat2"}}
	if !fexit.covers("__x64_sys_openat") || fexit.covers("__x64_sys_open") || fexit.covers("__x64_sys_creat") {
		t.Errorf("rank 1 with openat/openat2 hooked covers open or creat, or not openat")
	}
	rawtp := OpenCapture{Rank: openCaptureRawTp, Symbols: []string{"sys_enter", "sys_exit"}}
	if !rawtp.covers("__x64_sys_open") || !rawtp.covers("__arm64_sys_openat2") || rawtp.covers("__x64_sys_connect") {
		t.Errorf("rank 2 must cover every open-family wrapper and nothing else")
	}
	// raw_tp_native_syscall skips ia32 (TS_COMPAT) tasks, so rank 2 records
	// none of the ia32 table: the kprobe pairs on those entries stay.
	for _, sym := range []string{"__ia32_compat_sys_open", "__ia32_compat_sys_openat", "__ia32_sys_creat", "__ia32_sys_openat2"} {
		if rawtp.covers(sym) || fexit.covers(sym) {
			t.Errorf("%s: a rank that does not record the ia32 table covers its entry", sym)
		}
	}
	if (OpenCapture{Rank: openCaptureKretprobe}).covers("__x64_sys_openat") {
		t.Error("rank 3 covers nothing: the kprobes are the capture")
	}
}

// A forced lower rank never loads the ranks above it.
func TestPruneOpenCaptureHonoursTheForcedRank(t *testing.T) {
	spec := func() *cebpf.CollectionSpec {
		s := &cebpf.CollectionSpec{Programs: map[string]*cebpf.ProgramSpec{"kprobe_openat_x64": {}, rawTpSysEnterProgram: {}, rawTpSysExitProgram: {}}}
		for _, p := range openCaptureProgramsFor("amd64") {
			s.Programs[p.fentry] = &cebpf.ProgramSpec{}
			s.Programs[p.fexit] = &cebpf.ProgramSpec{}
		}
		return s
	}
	s := spec()
	pruneOpenCapture(s, "amd64", kver66, x86FuncArgs, "2")
	if _, ok := s.Programs["fexit_openat_x64"]; ok || len(s.Programs) != 3 {
		t.Errorf("forced 2: %d programs left, fexit present %v; want the kprobe and the two raw tracepoints", len(s.Programs), ok)
	}
	s = spec()
	pruneOpenCapture(s, "amd64", kver66, x86FuncArgs, "3")
	if len(s.Programs) != 1 {
		t.Errorf("forced 3: %d programs left, want only the kprobe", len(s.Programs))
	}
	s = spec()
	pruneOpenCapture(s, "amd64", kver66, x86FuncArgs, "1")
	if len(s.Programs) != 11 {
		t.Errorf("forced 1: %d programs left, want all 11", len(s.Programs))
	}
}

// A load that fails on an open-capture program is retried without that
// rank, so the planner records the rank as tried instead of the tracer
// failing to start; any other load error is returned as is.
func TestLoadWithOpenCaptureFallbackDropsTheFailingRank(t *testing.T) {
	spec := &cebpf.CollectionSpec{Programs: map[string]*cebpf.ProgramSpec{"kprobe_openat_x64": {}, rawTpSysEnterProgram: {}, rawTpSysExitProgram: {}}}
	for _, p := range openCaptureProgramsFor(runtime.GOARCH) {
		spec.Programs[p.fentry] = &cebpf.ProgramSpec{}
		spec.Programs[p.fexit] = &cebpf.ProgramSpec{}
	}
	progs := openCaptureProgramsFor(runtime.GOARCH)
	if len(progs) == 0 {
		t.Skip("no fentry/fexit programs for " + runtime.GOARCH)
	}
	loads := 0
	load := func(s *cebpf.CollectionSpec) (*cebpf.Collection, error) {
		loads++
		if _, ok := s.Programs[progs[0].fexit]; ok {
			return nil, fmt.Errorf("program %s: load: trampoline refused", progs[0].fexit)
		}
		return &cebpf.Collection{}, nil
	}
	coll, err := loadWithOpenCaptureFallback(spec, load)
	if err != nil || coll == nil || loads != 2 {
		t.Fatalf("err %v coll %v loads %d; want a second load without rank 1", err, coll != nil, loads)
	}
	for _, p := range progs {
		if _, ok := spec.Programs[p.fentry]; ok {
			t.Errorf("%s still in the spec after rank 1 failed to load", p.fentry)
		}
	}
	if _, ok := spec.Programs[rawTpSysEnterProgram]; !ok {
		t.Error("rank 2 was dropped although only rank 1 failed")
	}

	other := errors.New("map events: cannot allocate memory")
	loads = 0
	if _, err := loadWithOpenCaptureFallback(spec, func(*cebpf.CollectionSpec) (*cebpf.Collection, error) { loads++; return nil, other }); !errors.Is(err, other) || loads != 1 {
		t.Errorf("an unrelated load error was retried (%d loads) or rewritten (%v)", loads, err)
	}
	if openCaptureRankInError("amd64", fmt.Errorf("program raw_tp_sys_exit_open: bad")) != openCaptureRawTp {
		t.Error("a raw tracepoint load error is rank 2")
	}
}
