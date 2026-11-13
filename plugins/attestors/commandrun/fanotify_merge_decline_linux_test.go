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
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
)

// An open the eBPF tracer left to fanotify that the merge does not promote
// says why in its Reason, so a reader of the trace (and the next capture)
// can tell an order the handler disproved from one it could not pair
// (docs/design/planned/ebpf-unhashed-open-identity.md, step 1). The shape is
// the go_asm.h case of north star #18055: compile writes the file and closes
// it, and asm reads it.
func TestAnUnpromotedFanotifyOpenSaysWhyTheMergeDeclinedIt(t *testing.T) {
	const out = "/tmp/go-build1/b010/go_asm.h"
	built := sha256.Sum256([]byte("#define x 1\n"))
	holds := reasonFanotifyAuthoritative + ": eBPF openat content hash skipped (fanotify holds the digest)"
	compile := func() ProcessInfo {
		p := ProcessInfo{ProcessID: 1, UnhashedOpens: []UnhashedOpen{{Path: out, Reason: holds}}}
		p.noteWriteOpen(out)
		return p
	}
	asm := func() ProcessInfo {
		return ProcessInfo{ProcessID: 2, UnhashedOpens: []UnhashedOpen{{Path: out, Reason: holds}}}
	}
	for _, c := range []struct {
		name    string
		digests map[string][32]byte
		order   *fanotifyOrder
		pid     int
		want    string
	}{
		{"asm opened it before the last close-write", map[string][32]byte{out: built},
			&fanotifyOrder{readers: map[string]map[int]bool{out: {}}, closed: map[string]uint64{out: 5},
				opens: map[string]map[int][]fanotify.Open{out: {2: {{Seq: 3}}}}},
			2, "not every open of the path by this process followed the last close-write"},
		{"the handler recorded no open by asm", map[string][32]byte{out: built},
			&fanotifyOrder{readers: map[string]map[int]bool{out: {}}, closed: map[string]uint64{out: 5},
				opens: map[string]map[int][]fanotify.Open{out: {}}},
			2, "the fanotify handler recorded no open of the path by this process"},
		{"fanotify kept no digest of the path", map[string][32]byte{"/tmp/go-build1/b010/_pkg_.a": built},
			&fanotifyOrder{readers: map[string]map[int]bool{out: {2: true}}},
			2, "fanotify kept no digest of the path"},
		{"compile's own read-back", map[string][32]byte{out: built},
			&fanotifyOrder{readers: map[string]map[int]bool{out: {2: true}}, closed: map[string]uint64{out: 5},
				opens: map[string]map[int][]fanotify.Open{out: {1: {{Seq: 2}}}}},
			1, "this process opened the path to write and its read-back did not follow its last close-write"},
	} {
		t.Run(c.name, func(t *testing.T) {
			procs := []ProcessInfo{compile(), asm()}
			mergeFanotifyDigests(procs, c.digests, c.order)
			for _, p := range procs {
				if p.ProcessID != c.pid {
					continue
				}
				if len(p.UnhashedOpens) != 1 {
					t.Fatalf("pid %d: the open was promoted or dropped: %+v", p.ProcessID, p)
				}
				r := p.UnhashedOpens[0].Reason
				if !strings.HasPrefix(r, holds) || !strings.Contains(r, "merge declined: "+c.want) {
					t.Errorf("pid %d reason %q: want the original reason and %q", p.ProcessID, r, "merge declined: "+c.want)
				}
			}
		})
	}

	// A reason that is not fanotify's is left exactly as it was.
	other := ProcessInfo{ProcessID: 3, UnhashedOpens: []UnhashedOpen{{Path: out, Reason: "file removed before hash"}}}
	procs := []ProcessInfo{other}
	mergeFanotifyDigests(procs, map[string][32]byte{"/elsewhere": built}, nil)
	if got := procs[0].UnhashedOpens[0].Reason; got != "file removed before hash" {
		t.Errorf("a non-fanotify reason changed: %q", got)
	}
}
