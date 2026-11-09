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
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// fanotify's digest bound to an open (#18220) is of the bytes that open
// began on. It is evidence of what the open read only if nothing wrote the
// file between the hash and the read, and the merge has no watch that could
// show that (design fanotify-read-back-by-file-identity 2.4, #18188). A
// write-open is exactly how such a write happens: the reader's own (O_RDWR,
// then a write through it or a truncate), or any traced process's (a held
// write descriptor, a shared writable mapping). #18238 credited the bound
// digest through both, so the attestation signed the open-time bytes for a
// read of others (forge F0008 on 7.2.13, ext4 and tmpfs: the open-time
// bytes signed for a read of zeros or of another writer's bytes in 17 to 20
// of 20 iterations per case; 0 of 20 before #18238, #18319). In most F0008
// runs fanotify kept no digest of the path at all, only the bound one, so
// the refusal must not depend on the path's digest being held.
//
// A write-open reaches the file under any of its names: a writer that opened
// a temporary and renamed it over the path, or opened a hard link to it,
// holds a descriptor to the very file the reader opens, though it never
// named the reader's path. So the refusal keys on the file (device and
// inode) as well as the path, ignores the generation (a reused inode number
// is refused, never credited), and refuses whenever an identity it needs is
// unknown.
func TestABoundReadTakesItsOwnDigestOnlyWhereNoTracedProcessWriteOpenedTheFile(t *testing.T) {
	const path = "/home/u/.cargo/.package-cache"
	atOpen := sha256.Sum256([]byte("a"))
	other := sha256.Sum256([]byte("another process's bytes"))
	holds := reasonFanotifyAuthoritative + ": eBPF openat content hash skipped (fanotify holds the digest)"
	noFd := reasonFanotifyAuthoritative + ": eBPF openat content hash skipped (no captured fd)"
	file := fileID{dev: 2049, ino: 100, gen: 1}
	elsewhere := fileID{dev: 2049, ino: 200, gen: 1}
	ro := func(seq uint32) openOrder { return openOrder{read: true, id: file, fanSeq: seq} }
	rw := func(seq uint32) openOrder { return openOrder{read: true, write: true, id: file, fanSeq: seq} }
	// a write-open: by the reader itself (self) or a sibling, of name, reaching id;
	// read is false for O_WRONLY.
	type wopen struct {
		self bool
		name string
		id   fileID
		read bool
	}
	for _, c := range []struct {
		name   string
		reason string
		opens  []openOrder
		writes []wopen
		bound  map[uint32][32]byte
		credit bool
	}{
		// the bound digest stands where no traced process opened the file to write
		{"bound read-only open", holds, []openOrder{ro(7)}, nil, map[uint32][32]byte{7: atOpen}, true},
		{"bound read-only open, no captured fd", noFd, []openOrder{ro(7)}, nil, map[uint32][32]byte{7: atOpen}, true},
		{"two read-only opens bound to the same bytes", holds, []openOrder{ro(7), ro(9)}, nil, map[uint32][32]byte{7: atOpen, 9: atOpen}, true},
		{"a sibling wrote an unrelated file", holds, []openOrder{ro(7)},
			[]wopen{{name: "/w/out", id: elsewhere}}, map[uint32][32]byte{7: atOpen}, true},
		{"the reader's open is unidentified, nothing write-opened", holds, []openOrder{{read: true, fanSeq: 7}}, nil, map[uint32][32]byte{7: atOpen}, true},
		// F0008 (forge, main 00b264b268): a write could have come between the hash and the read
		{"bound O_RDWR open of an existing file", holds, []openOrder{rw(7)}, []wopen{{self: true, name: path, id: file, read: true}},
			map[uint32][32]byte{7: atOpen}, false},
		{"bound O_RDWR open, no captured fd", noFd, []openOrder{rw(7)}, []wopen{{self: true, name: path, id: file, read: true}},
			map[uint32][32]byte{7: atOpen}, false},
		// O_RDONLY|O_TRUNC is write intent (isWriteIntentFlags), recorded as a readable write-open
		{"bound O_RDONLY|O_TRUNC open", holds, []openOrder{rw(7)}, []wopen{{self: true, name: path, id: file, read: true}},
			map[uint32][32]byte{7: atOpen}, false},
		{"the reader wrote the file after its read", holds, []openOrder{ro(7)}, []wopen{{self: true, name: path, id: file}},
			map[uint32][32]byte{7: atOpen}, false},
		{"a sibling held an O_WRONLY descriptor", holds, []openOrder{ro(7)}, []wopen{{name: path, id: file}},
			map[uint32][32]byte{7: atOpen}, false},
		{"a sibling mapped it writable (O_RDWR, MAP_SHARED)", noFd, []openOrder{ro(7)}, []wopen{{name: path, id: file, read: true}},
			map[uint32][32]byte{7: atOpen}, false},
		// the same file under another name
		{"a sibling's temporary renamed over the path, its descriptor held", holds, []openOrder{ro(7)},
			[]wopen{{name: "/home/u/.cargo/.tmp-ab12", id: file}}, map[uint32][32]byte{7: atOpen}, false},
		{"a sibling write-opened a hard link to it", holds, []openOrder{ro(7)},
			[]wopen{{name: "/home/u/link", id: file, read: true}}, map[uint32][32]byte{7: atOpen}, false},
		{"a deleted temporary's inode number reused, other generation", holds, []openOrder{ro(7)},
			[]wopen{{name: "/tmp/cc1.o", id: fileID{dev: file.dev, ino: file.ino, gen: 9}}}, map[uint32][32]byte{7: atOpen}, false},
		{"a deleted temporary's inode number reused, no generation", holds, []openOrder{ro(7)},
			[]wopen{{name: "/tmp/cc1.o", id: fileID{dev: file.dev, ino: file.ino}}}, map[uint32][32]byte{7: atOpen}, false},
		// identity unknown: no write can be shown to have missed the file
		{"a sibling's write-open is unidentified", holds, []openOrder{ro(7)},
			[]wopen{{name: "/w/out"}}, map[uint32][32]byte{7: atOpen}, false},
		{"the reader's open is unidentified, a sibling wrote elsewhere", holds, []openOrder{{read: true, fanSeq: 7}},
			[]wopen{{name: "/w/out", id: elsewhere}}, map[uint32][32]byte{7: atOpen}, false},
		// boundOpenDigest's own refusals
		{"the open created the file", holds, []openOrder{{read: true, created: true, id: file, fanSeq: 7}}, nil, map[uint32][32]byte{7: atOpen}, false},
		{"unbound", holds, []openOrder{ro(0)}, nil, map[uint32][32]byte{7: atOpen}, false},
		{"one of two opens unbound", holds, []openOrder{ro(7), ro(0)}, nil, map[uint32][32]byte{7: atOpen}, false},
		{"two opens bound to different bytes", holds, []openOrder{ro(7), ro(9)}, nil, map[uint32][32]byte{7: atOpen, 9: other}, false},
		{"a sequence the harvest does not hold", holds, []openOrder{ro(8)}, nil, map[uint32][32]byte{7: atOpen}, false},
	} {
		for _, pathDigest := range []string{"path digest held", "no path digest"} {
			t.Run(c.name+"/"+pathDigest, func(t *testing.T) {
				procs := []ProcessInfo{{ProcessID: 1, UnhashedOpens: []UnhashedOpen{{Path: path, Reason: c.reason}}}}
				for _, o := range c.opens {
					procs[0].noteOpenOrder(path, o)
				}
				for _, w := range c.writes {
					if !w.self {
						procs = append(procs, ProcessInfo{ProcessID: 1 + len(procs)})
					}
					p := &procs[len(procs)-1]
					if w.self {
						p = &procs[0]
					}
					if !(w.self && w.name == path && w.read) { // a readable self write-open is c.opens' rw
						p.noteOpenOrder(w.name, openOrder{read: w.read, write: true, id: w.id})
					}
					p.noteWriteOpen(w.name)
				}
				fan := map[string][32]byte{path: other}
				if pathDigest == "no path digest" {
					fan = map[string][32]byte{"/elsewhere": other}
				}
				mergeFanotifyDigests(procs, fan, &fanotifyOrder{bound: c.bound})
				got := procs[0]
				ds := got.OpenedFiles[path][cryptoutil.DigestValue{Hash: crypto.SHA256}]
				if c.credit && ds != hex.EncodeToString(atOpen[:]) {
					t.Fatalf("not credited its own open's digest: unhashed %+v, opened %v", got.UnhashedOpens, got.OpenedFiles[path])
				}
				if !c.credit && ds == hex.EncodeToString(atOpen[:]) {
					t.Fatalf("credited the bound digest: unhashed %+v, opened %v", got.UnhashedOpens, got.OpenedFiles[path])
				}
				// Refused, the read is what it was before #18238: a gap, or the
				// path's digest where takes() gives it (only a path no traced
				// process write-opened by this name).
				if !c.credit && ds != "" && ds != hex.EncodeToString(other[:]) {
					t.Fatalf("refused read carries neither a gap nor the path's digest: %v", got.OpenedFiles[path])
				}
				if !c.credit && ds == "" {
					if kept := len(got.UnhashedOpens) == 1 && got.UnhashedOpens[0].Path == path; !kept {
						t.Fatalf("a refused read is not a gap: unhashed %+v", got.UnhashedOpens)
					}
				}
			})
		}
	}
}

// A path-replaced read keeps its gap whatever its binding.
func TestAPathReplacedReadIsNeverCreditedTheBoundDigest(t *testing.T) {
	const path = "/w/x"
	atOpen := sha256.Sum256([]byte("a"))
	p := ProcessInfo{ProcessID: 1, UnhashedOpens: []UnhashedOpen{{Path: path, Reason: reasonPathReplaced + ": another stable digest of this path in the same process"}},
		openOrder: map[string][]openOrder{path: {{read: true, fanSeq: 7}}}}
	procs := []ProcessInfo{p}
	mergeFanotifyDigests(procs, map[string][32]byte{path: atOpen}, &fanotifyOrder{bound: map[uint32][32]byte{7: atOpen}})
	if len(procs[0].UnhashedOpens) != 1 || procs[0].OpenedFiles[path] != nil {
		t.Fatalf("path-replaced read credited: unhashed %+v, opened %v", procs[0].UnhashedOpens, procs[0].OpenedFiles[path])
	}
	if !strings.HasPrefix(procs[0].UnhashedOpens[0].Reason, reasonPathReplaced) {
		t.Fatalf("gap reason changed: %q", procs[0].UnhashedOpens[0].Reason)
	}
}
