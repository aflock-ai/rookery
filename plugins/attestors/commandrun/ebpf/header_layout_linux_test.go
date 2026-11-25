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
	"testing"

	"github.com/cilium/ebpf/btf"
)

// The event sizes live beside the linux-only decoders, so their half of the
// layout ratchet runs on linux.
func TestCommittedObjectsEventSizesMatchDecoder(t *testing.T) {
	for _, obj := range committedObjects {
		t.Run(obj, func(t *testing.T) {
			spec := loadCommittedSpec(t, obj)
			// Every event the object's BTF describes starts with the header
			// and is the size the decoder's guard demands: a header that
			// grows without the decoder (or the reverse) shifts every field
			// after it. A struct only ever on the stack has no BTF; the
			// openat and file mutation events always do.
			for _, e := range []struct {
				name     string
				size     int
				required bool
			}{
				{"openat_event", openatEventSize, true},
				{"file_mutation_event", fileMutationEventSize, true},
				{"security_event", securityEventSize, false},
				{"security_xfer_event", securityXferEventSize, false},
				{"write_event", writeEventSize, false},
				{"net_event", netEventSize, false},
				{"send_event", sendEventSize, false},
			} {
				var ev *btf.Struct
				if err := spec.Types.TypeByName(e.name, &ev); err != nil {
					if e.required {
						t.Errorf("struct %s: %v", e.name, err)
					}
					continue
				}
				if len(ev.Members) == 0 || ev.Members[0].Name != "hdr" || ev.Members[0].Offset != 0 {
					t.Errorf("%s does not start with hdr at offset 0: %v", e.name, ev.Members)
				}
				if int(ev.Size) != e.size {
					t.Errorf("%s is %d bytes, the decoder reads %d", e.name, ev.Size, e.size)
				}
			}
		})
	}
}

// execve_event ends in a 128 KiB argv, so its BTF size is the fixed part the
// decoder checks plus execArgvMax. The image state sits between img_dev /
// kpath_len and kpath: a field the decoder moved without the program (or the
// reverse) shifts kpath and argv under every exec record.
func TestCommittedObjectsExecveEventLayoutMatchesDecoder(t *testing.T) {
	const imgOff = cilockHdrSize + taskCommLen + 4 + 4 + maxPath
	want := map[string]uint32{
		"img_ino":        imgOff,
		"img_dev":        imgOff + 8,
		"kpath_len":      imgOff + 12,
		"img_ctime_sec":  imgOff + 16,
		"img_ctime_nsec": imgOff + 24,
		"img_size":       imgOff + 32,
		"kpath":          imgOff + 16 + execImageStateLen,
		"argv":           execveEventSize,
	}
	for _, obj := range committedObjects {
		t.Run(obj, func(t *testing.T) {
			spec := loadCommittedSpec(t, obj)
			var ev *btf.Struct
			if err := spec.Types.TypeByName("execve_event", &ev); err != nil {
				t.Fatal(err)
			}
			if int(ev.Size) != execveEventSize+execArgvMax {
				t.Errorf("execve_event is %d bytes, the decoder reads %d + %d argv", ev.Size, execveEventSize, execArgvMax)
			}
			got := map[string]uint32{}
			for _, m := range ev.Members {
				got[m.Name] = m.Offset.Bytes()
			}
			for name, off := range want {
				if g, ok := got[name]; !ok || g != off {
					t.Errorf("execve_event.%s at %d (present %v), the decoder reads %d", name, g, ok, off)
				}
			}
		})
	}
}
