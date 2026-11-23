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

package commandrun

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// #15636, #15637, #16138: fanotify hashes a file the build's process group
// opened through io_uring, open(2), creat(2) or open_by_handle_at, none of
// which the eBPF tracer records. The digest used to sit only in
// summary.fanotifyOnlyDigests, neither a material nor a gap, so the
// attestation read like a lossless run. Every such file is now a material
// with fanotify's open-time digest and source fanotify-open: what fanotify
// observed, with no verdict on why the file was opened. An exec image is one
// too, since the same program may also have been read (packed into an
// archive) and the trace cannot tell the two opens apart. A created output
// never reaches this list: the handler drops an open queued before the path's
// last close-write (TestWrittenOpen_CreatedOutputDigestIsNeverReported).
func TestTraceInputs_FanotifyOnlyOpenIsAMaterial(t *testing.T) {
	const in, exe, recorded = "/ws/input.bin", "/usr/bin/chanio", "/ws/other.c"
	rc := New()
	rc.Processes = []ProcessInfo{
		{ProcessID: 10, Program: exe, ProgramDigest: sha256Set("bb"), OpenedFiles: map[string]cryptoutil.DigestSet{recorded: sha256Set("cc")}},
	}
	rc.Summary = &TraceSummary{FanotifyOnlyDigests: map[string]string{in: "aa", exe: "bb", recorded: "dd", "/ws/unhashed": ""}}
	got := rc.TraceInputs()
	for path, digest := range map[string]string{in: "aa", exe: "bb"} {
		e, ok := got[path]
		if !ok || e.Source != traceInputFanotifySource || e.Digest["sha256"] != digest {
			t.Errorf("%s: material %+v (present %v), want source %q and fanotify's digest %s", path, e, ok, traceInputFanotifySource, digest)
		}
	}
	if e := got[recorded]; e.Source != "trace-readtap" || e.Digest["sha256"] != "cc" {
		t.Errorf("a recorded read lost its record to fanotify's: %+v", e)
	}
	if _, ok := got["/ws/unhashed"]; ok {
		t.Errorf("an empty fanotify digest became a material: %v", got)
	}
	if len(got) != 3 {
		t.Errorf("materials = %v, want exactly the input, the program and the recorded read", got)
	}
}
