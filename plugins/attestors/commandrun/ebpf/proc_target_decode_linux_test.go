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

package ebpf

import (
	"encoding/binary"
	"testing"

	"github.com/cilium/ebpf/btf"
)

func putHdr(raw []byte, typ uint32) {
	binary.LittleEndian.PutUint32(raw[hdrEventTypeOff:], typ)
	binary.LittleEndian.PutUint32(raw[hdrPIDOff:], 77)
	binary.LittleEndian.PutUint32(raw[hdrTGIDOff:], 70)
}

func TestDecodeProcTargetEvent(t *testing.T) {
	raw := make([]byte, procTargetEventSize)
	putHdr(raw, EVT_PROC_TARGET)
	o := cilockHdrSize
	binary.LittleEndian.PutUint64(raw[o:], 41452)
	binary.LittleEndian.PutUint32(raw[o+8:], 0x1a<<20|3) // kernel MKDEV(26, 3)
	binary.LittleEndian.PutUint32(raw[o+12:], 9)
	binary.LittleEndian.PutUint32(raw[o+16:], 12708)
	binary.LittleEndian.PutUint32(raw[o+20:], 12700)
	binary.LittleEndian.PutUint32(raw[o+24:], 4026531836)
	binary.LittleEndian.PutUint32(raw[o+28:], 4026532500)
	binary.LittleEndian.PutUint64(raw[o+32:], 123456789)
	copy(raw[o+40:], "uid_map")
	ev, err := decodeEvent(raw)
	if err != nil || ev.ProcTarget == nil {
		t.Fatalf("decode: %v, %+v", err, ev)
	}
	p := ev.ProcTarget
	if p.Ino != 41452 || p.Dev != userDev(0x1a<<20|3) || p.Gen != 9 || p.Tid != 12708 || p.TGID != 12700 ||
		p.Ns != 4026531836 || p.ReaderNs != 4026532500 || p.Start != 123456789 || p.Name != "uid_map" || p.EventHeader.TGID != 70 {
		t.Fatalf("decoded %+v", p)
	}
	if _, err := decodeEvent(raw[:procTargetEventSize-1]); err == nil {
		t.Fatal("a short proc target record decoded")
	}
}

func TestDecodeProcRenameEvent(t *testing.T) {
	raw := make([]byte, procRenameEventSize)
	putHdr(raw, EVT_PROC_RENAME)
	o := cilockHdrSize
	binary.LittleEndian.PutUint32(raw[o:], 501)
	binary.LittleEndian.PutUint32(raw[o+4:], 500)
	binary.LittleEndian.PutUint32(raw[o+8:], procRenameTargetWatched)
	copy(raw[o+16:], "evil name")
	ev, err := decodeEvent(raw)
	if err != nil || ev.ProcRename == nil {
		t.Fatalf("decode: %v, %+v", err, ev)
	}
	r := ev.ProcRename
	if r.Tid != 501 || r.TGID != 500 || r.CallerWatched || !r.TargetWatched || r.Comm != "evil name" || r.EventHeader.TGID != 70 {
		t.Fatalf("decoded %+v", r)
	}
	if _, err := decodeEvent(raw[:procRenameEventSize-1]); err == nil {
		t.Fatal("a short rename record decoded")
	}
}

// The decoder reads both records at fixed offsets; the committed objects must
// put every member there, and carry the counters and the probe.
func TestCommittedObjectsProcRecordsMatchDecoder(t *testing.T) {
	type member struct {
		name string
		off  uint32
		size uint32
	}
	structs := map[string]struct {
		size    uint32
		members []member
	}{
		"proc_target_event": {procTargetEventSize, []member{
			{"ino", cilockHdrSize, 8}, {"dev", cilockHdrSize + 8, 4}, {"gen", cilockHdrSize + 12, 4},
			{"tid", cilockHdrSize + 16, 4}, {"tgid", cilockHdrSize + 20, 4},
			{"ns", cilockHdrSize + 24, 4}, {"reader_ns", cilockHdrSize + 28, 4},
			{"start", cilockHdrSize + 32, 8}, {"name", cilockHdrSize + 40, procNameLen},
		}},
		"proc_rename_event": {procRenameEventSize, []member{
			{"tid", cilockHdrSize, 4}, {"tgid", cilockHdrSize + 4, 4}, {"flags", cilockHdrSize + 8, 4},
			{"comm", cilockHdrSize + 16, taskCommLen},
		}},
	}
	for _, obj := range committedObjects {
		t.Run(obj, func(t *testing.T) {
			spec := loadCommittedSpec(t, obj)
			for name, want := range structs {
				s := btfStruct(t, spec, name)
				if s.Size != want.size {
					t.Errorf("%s is %d bytes, decoder assumes %d", name, s.Size, want.size)
				}
				byName := map[string]btf.Member{}
				for _, m := range s.Members {
					byName[m.Name] = m
				}
				for _, w := range want.members {
					m, ok := byName[w.name]
					if !ok {
						t.Errorf("%s has no member %q", name, w.name)
						continue
					}
					if got := m.Offset.Bytes(); got != w.off {
						t.Errorf("%s.%s at %d, decoder reads %d", name, w.name, got, w.off)
					}
					if sz, err := btf.Sizeof(m.Type); err != nil || uint32(sz) != w.size {
						t.Errorf("%s.%s size %d (%v), decoder reads %d", name, w.name, sz, err, w.size)
					}
				}
			}
			if _, ok := spec.Programs[procRenameProgram]; !ok {
				t.Errorf("program %s missing", procRenameProgram)
			}
			if m, ok := spec.Maps[procStatsMap]; !ok || m.ValueSize != 8 || m.MaxEntries < procStatSlots {
				t.Errorf("map %s: %+v, want a u64 array with %d slots", procStatsMap, m, procStatSlots)
			}
		})
	}
}

func TestProcRenameProbeNamesTheFunctionEveryRenameEndsIn(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		progs, syms := kprobeNamesFor(arch)
		found := false
		for i, p := range progs {
			if p == procRenameProgram {
				found = syms[i] == ProcRenameSymbol
			}
		}
		if !found {
			t.Errorf("%s: %s is not paired with %s", arch, procRenameProgram, ProcRenameSymbol)
		}
	}
}

// A target record the ring refused, a witness not attached, a skipped probe run,
// an unmeasured return probe or uncounted kprobe skips turn the targets off.
// The count of procfs opens plays no part: the witness answers each one itself.
func TestProcTargetsObservedNeedsNoLostRecord(t *testing.T) {
	for _, c := range []struct {
		name      string
		refused   uint64
		noWitness bool
		m         ProbeMisses
		want      bool
	}{
		{"clean", 0, false, ProbeMisses{}, true},
		{"the open witness is not attached", 0, true, ProbeMisses{}, false},
		{"ring refused one", 1, false, ProbeMisses{}, false},
		{"a probe missed a run", 0, false, ProbeMisses{Missed: 1}, false},
		{"a return probe unmeasured", 0, false, ProbeMisses{ReturnsUnmeasured: 1}, false},
		{"kprobe skips uncounted", 0, false, ProbeMisses{KprobeSkipsUncounted: true}, false},
	} {
		if got := procTargetsObserved(c.refused, !c.noWitness, c.m); got != c.want {
			t.Errorf("%s: observed %v, want %v", c.name, got, c.want)
		}
	}
}
