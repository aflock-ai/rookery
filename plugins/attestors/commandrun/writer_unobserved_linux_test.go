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
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// The reads a born, clean inode with no observed write left uncredited are
// counted apart in the diagnostics (writeUnobserved).
func TestWriteUnobservedCountsTheUncreditedReads(t *testing.T) {
	on := ebpf.WritersCapture{Mode: ebpf.WritersModeBornLedger, MissesMeasured: true}
	p := &ProcessInfo{ProcessID: 7, UnhashedOpens: []UnhashedOpen{{Path: "/w/ns/f", Reason: "x",
		writer: writerSnapshot{state: ebpf.WriterStateCreatedNow, id: fileID{dev: 1, ino: 2}}}}}
	d := applyWriterVerdicts(map[int]*ProcessInfo{7: p}, on, func(uint64, uint64, uint32) (bool, bool, error) { return true, true, nil })
	if d.WriteUnobserved != 1 || d.BuildWritten != 0 {
		t.Fatalf("diagnostics = %+v, want WriteUnobserved 1", d)
	}
}
