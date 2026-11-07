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
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// committedObjects are the two objects the build embeds (bpf_object_amd64.go,
// bpf_object_other.go). Reading them from disk keeps this test off the
// kernel and off a build tag, so it runs wherever go test does.
var committedObjects = []string{
	"bpf/openat_kprobe_x86.bpf.o",
	"bpf/openat_kprobe.bpf.o",
}

func loadCommittedSpec(t *testing.T, path string) *ebpf.CollectionSpec {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return spec
}

func btfStruct(t *testing.T, spec *ebpf.CollectionSpec, name string) *btf.Struct {
	t.Helper()
	var s *btf.Struct
	if err := spec.Types.TypeByName(name, &s); err != nil {
		t.Fatalf("struct %s: %v", name, err)
	}
	return s
}

// The Go decoder reads the header at fixed offsets. A C change that renames,
// moves or resizes a member would shift every decoded field without an error,
// so the object's own BTF is held to the decoder's constants here.
func TestCommittedObjectsHeaderLayoutMatchesDecoder(t *testing.T) {
	want := []struct {
		name string
		off  uint32
		size uint32
	}{
		{"event_type", hdrEventTypeOff, 4},
		{"flags", hdrFlagsOff, 4},
		{"timestamp_ns", hdrTimestampNsOff, 8},
		{"pid", hdrPIDOff, 4},
		{"tgid", hdrTGIDOff, 4},
		{"ppid", hdrPPIDOff, 4},
		{"ns_tgid", hdrNsTGIDOff, 4},
		{"task_start", hdrTaskStartOff, 8},
		{"leader_start", hdrLeaderStartOff, 8},
		{"parent_start", hdrParentStartOff, 8},
	}
	for _, obj := range committedObjects {
		t.Run(obj, func(t *testing.T) {
			spec := loadCommittedSpec(t, obj)
			hdr := btfStruct(t, spec, "cilock_evt_hdr")
			if hdr.Size != cilockHdrSize {
				t.Errorf("cilock_evt_hdr size = %d, decoder assumes %d", hdr.Size, cilockHdrSize)
			}
			if len(hdr.Members) != len(want) {
				t.Errorf("cilock_evt_hdr has %d members, decoder knows %d", len(hdr.Members), len(want))
			}
			byName := map[string]btf.Member{}
			for _, m := range hdr.Members {
				byName[m.Name] = m
			}
			for _, w := range want {
				m, ok := byName[w.name]
				if !ok {
					t.Errorf("cilock_evt_hdr has no member %q", w.name)
					continue
				}
				if got := m.Offset.Bytes(); got != w.off {
					t.Errorf("%s at offset %d, decoder reads %d", w.name, got, w.off)
				}
				sz, err := btf.Sizeof(m.Type)
				if err != nil {
					t.Errorf("%s size: %v", w.name, err)
				} else if uint32(sz) != w.size {
					t.Errorf("%s is %d bytes, decoder reads %d", w.name, sz, w.size)
				}
			}

		})
	}
}

// The kernel half of container admission: the fork hook that marks lineage
// without a trampoline, the hooks it works beside, and the counters
// AdmissionCapture reads. A rebuild that drops one fails here, not on a
// kernel.
func TestCommittedObjectsCarryAdmissionPrograms(t *testing.T) {
	for _, obj := range committedObjects {
		t.Run(obj, func(t *testing.T) {
			spec := loadCommittedSpec(t, obj)
			for _, p := range []string{"tp_btf_sched_process_fork", "tp_btf_sched_switch", "fentry_wake_up_new_task"} {
				if _, ok := spec.Programs[p]; !ok {
					t.Errorf("program %s missing", p)
				}
			}
			// A clone/fork/vfork return value is the child's pid in the
			// caller's namespace; written into watched_pids (global pids) it
			// admits host tasks whenever cilock runs in a container.
			for name := range spec.Programs {
				for _, bad := range []string{"kretprobe_clone", "kretprobe_vfork", "kretprobe_fork"} {
					if strings.HasPrefix(name, bad) {
						t.Errorf("program %s: a fork-family return probe reads a namespace-local pid", name)
					}
				}
			}
			m, ok := spec.Maps[admissionStatsMap]
			if !ok {
				t.Fatalf("map %s missing", admissionStatsMap)
			}
			if m.Type != ebpf.PerCPUArray || m.ValueSize != 8 || m.MaxEntries < admissionSlots {
				t.Errorf("%s: type %v value %d entries %d, want PerCPUArray of u64 with >= %d entries",
					admissionStatsMap, m.Type, m.ValueSize, m.MaxEntries, admissionSlots)
			}
		})
	}
}

// decodeOpenatEvent reads the opening thread's pid-namespace id at a fixed
// offset; the committed objects must put it there.
func TestCommittedObjectsOpenatNsPIDMatchesDecoder(t *testing.T) {
	for _, obj := range committedObjects {
		t.Run(obj, func(t *testing.T) {
			ev := btfStruct(t, loadCommittedSpec(t, obj), "openat_event")
			for _, m := range ev.Members {
				if m.Name == "ns_pid" {
					if got := m.Offset.Bytes(); got != cilockHdrSize+48 {
						t.Errorf("openat_event.ns_pid at offset %d, decoder reads %d", got, cilockHdrSize+48)
					}
					return
				}
			}
			t.Errorf("openat_event has no ns_pid member")
		})
	}
}
