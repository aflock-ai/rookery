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
		// #18315: the file changed after fanotify hashed it, where no write was seen
		{"the file no longer held the bytes fanotify hashed", map[string][32]byte{"/tmp/go-build1/b010/_pkg_.a": built},
			&fanotifyOrder{readers: map[string]map[int]bool{out: {2: true}}, changed: map[string]bool{out: true}},
			2, "fanotify dropped its digest of the path: the file no longer held the bytes it hashed (#18315)"},
		{"removed before harvest, a write the handler cannot see may have come first", map[string][32]byte{"/tmp/go-build1/b010/_pkg_.a": built, out: built},
			&fanotifyOrder{readers: map[string]map[int]bool{out: {2: true}}, removed: map[string]bool{out: true}},
			2, "removed-before-harvest: fanotify's digest of the path could not be re-checked, the file being gone or replaced, and a write the handler cannot see may have come before the read (#18315)"},
		{"removed before harvest, the only digest held", map[string][32]byte{out: built},
			&fanotifyOrder{readers: map[string]map[int]bool{out: {2: true}}, removed: map[string]bool{out: true}},
			2, "removed-before-harvest: fanotify's digest of the path could not be re-checked, the file being gone or replaced, and a write the handler cannot see may have come before the read (#18315)"},
		{"changed, the only digest dropped", map[string][32]byte{},
			&fanotifyOrder{readers: map[string]map[int]bool{out: {2: true}}, changed: map[string]bool{out: true}},
			2, "fanotify dropped its digest of the path: the file no longer held the bytes it hashed (#18315)"},
		{"unverified, the only digest dropped", map[string][32]byte{},
			&fanotifyOrder{readers: map[string]map[int]bool{out: {2: true}}, unverified: map[string]bool{out: true}},
			2, "fanotify dropped its digest of the path: the file it hashed could not be checked at harvest, being removed, replaced or unreadable (#18315)"},
		// #24600: written after the hash, the hashed bytes back by harvest (A to B to A)
		{"written, the only digest dropped", map[string][32]byte{},
			&fanotifyOrder{readers: map[string]map[int]bool{out: {2: true}}, written: map[string]bool{out: true}},
			2, reasonDigestWritten},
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

	// Two processes opened one name: the older open's file was replaced, the
	// newer open's replacement changed. Each keeps its own cause by FanSeq.
	{
		oldOpen := ProcessInfo{ProcessID: 5, UnhashedOpens: []UnhashedOpen{{Path: out, Reason: holds}}}
		oldOpen.noteOpenOrder(out, openOrder{read: true, fanSeq: 7})
		newOpen := ProcessInfo{ProcessID: 6, UnhashedOpens: []UnhashedOpen{{Path: out, Reason: holds}}}
		newOpen.noteOpenOrder(out, openOrder{read: true, fanSeq: 9})
		procs := []ProcessInfo{oldOpen, newOpen}
		mergeFanotifyDigests(procs, map[string][32]byte{}, &fanotifyOrder{
			boundWhy: map[uint32]string{7: "removed", 9: "changed"}, changed: map[string]bool{out: true}})
		for i, want := range []string{reasonDigestRemoved, reasonDigestChanged} {
			if r := procs[i].UnhashedOpens[0].Reason; !strings.Contains(r, want) {
				t.Errorf("pid %d reason %q, want it to carry %q", procs[i].ProcessID, r, want)
			}
		}
	}

	// A bound open whose file was written after the hash names that (#24600).
	{
		w := ProcessInfo{ProcessID: 8, UnhashedOpens: []UnhashedOpen{{Path: out, Reason: holds}}}
		w.noteOpenOrder(out, openOrder{read: true, fanSeq: 4})
		procs := []ProcessInfo{w}
		mergeFanotifyDigests(procs, map[string][32]byte{}, &fanotifyOrder{boundWhy: map[uint32]string{4: "written"}})
		if r := procs[0].UnhashedOpens[0].Reason; !strings.Contains(r, "merge declined: "+reasonDigestWritten) {
			t.Errorf("bound written reason %q, want %q", r, reasonDigestWritten)
		}
	}

	// One process opened both the original and its replacement: both causes stay.
	{
		both := ProcessInfo{ProcessID: 7, UnhashedOpens: []UnhashedOpen{{Path: out, Reason: holds}}}
		both.noteOpenOrder(out, openOrder{read: true, fanSeq: 7})
		both.noteOpenOrder(out, openOrder{read: true, fanSeq: 9})
		procs := []ProcessInfo{both}
		mergeFanotifyDigests(procs, map[string][32]byte{}, &fanotifyOrder{boundWhy: map[uint32]string{7: "removed", 9: "changed"}})
		r := procs[0].UnhashedOpens[0].Reason
		if !strings.Contains(r, reasonDigestRemoved) || !strings.Contains(r, reasonDigestChanged) {
			t.Errorf("same-process reason %q keeps one cause only", r)
		}
	}

	// A reason that is not fanotify's is left exactly as it was.
	other := ProcessInfo{ProcessID: 3, UnhashedOpens: []UnhashedOpen{{Path: out, Reason: "file removed before hash"}}}
	procs := []ProcessInfo{other}
	mergeFanotifyDigests(procs, map[string][32]byte{"/elsewhere": built}, nil)
	if got := procs[0].UnhashedOpens[0].Reason; got != "file removed before hash" {
		t.Errorf("a non-fanotify reason changed: %q", got)
	}
}
