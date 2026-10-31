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

package commandrun

import (
	"reflect"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// diagnostics.capture.open mirrors ebpf.OpenCapture and OpenCaptureCounters
// field for field. A field added on the ebpf side with no mirror here would
// be dropped from the attestation without a word, so every one must have a
// same-named field and arrive with its value.
func TestOpenCaptureDiagnosticsMirrorsTheConsumer(t *testing.T) {
	oc := ebpf.OpenCapture{
		Rank: 3, Mechanism: "kretprobe", Symbols: []string{"__x64_sys_openat"}, MissSource: "tracefs",
		MaxActive: 4096, Forced: true,
		TriedAndFailed: []ebpf.OpenCaptureAttempt{{Rank: 1, Mechanism: "fexit", Reason: "no BTF for __x64_sys_openat2"}},
	}
	cnt := ebpf.OpenCaptureCounters{ExitNoEntry: 1, InflightFail: 2, Emitted: 3, ScratchFail: 4}
	d := openCaptureDiagnosticsFrom(oc, cnt)
	dv := reflect.ValueOf(*d)
	for _, src := range []reflect.Value{reflect.ValueOf(oc), reflect.ValueOf(cnt)} {
		for i := 0; i < src.NumField(); i++ {
			name := src.Type().Field(i).Name
			f := dv.FieldByName(name)
			if !f.IsValid() {
				t.Errorf("OpenCaptureDiagnostics has no field %s (ebpf.%s)", name, src.Type().Name())
				continue
			}
			want := src.Field(i).Interface()
			got := f.Interface()
			if name == "TriedAndFailed" {
				if len(d.TriedAndFailed) != 1 || d.TriedAndFailed[0] != (OpenCaptureAttempt{Rank: 1, Mechanism: "fexit", Reason: "no BTF for __x64_sys_openat2"}) {
					t.Errorf("TriedAndFailed = %+v", d.TriedAndFailed)
				}
				continue
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s = %v, want %v", name, got, want)
			}
		}
	}
}
