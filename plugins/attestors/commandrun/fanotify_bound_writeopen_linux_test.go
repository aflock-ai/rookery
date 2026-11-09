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

// A readable write-open of a file that existed before it (cargo's
// ~/.cargo/.package-cache, go's telemetry counters, both O_RDWR) was left
// unhashed: the path's one fanotify digest may be of another process's open,
// so the merge gives a write-opener none (#14942), and the read counted in
// opens-unhashed though fanotify had hashed that very open (lane 0, main
// b2535ebb06: 48 of the 92 such reads on training). Since #18220 the digest is
// bound to the open it was taken for, so it is the bytes that open began on,
// the only ones the process read that it did not write itself. An open that
// created the file began on nothing the process did not write, and stays
// as it was; so does a read some of whose opens are unbound or bound to
// different bytes.
func TestABoundReadableWriteOpenOfAnExistingFileTakesItsOwnDigest(t *testing.T) {
	const path = "/home/u/.cargo/.package-cache"
	atOpen := sha256.Sum256(nil)
	other := sha256.Sum256([]byte("another process's bytes"))
	holds := reasonFanotifyAuthoritative + ": eBPF openat content hash skipped (fanotify holds the digest)"
	noFd := reasonFanotifyAuthoritative + ": eBPF openat content hash skipped (no captured fd)"
	for _, c := range []struct {
		name   string
		reason string
		opens  []openOrder
		bound  map[uint32][32]byte
		credit bool
	}{
		{"bound, existing file", holds, []openOrder{{read: true, write: true, fanSeq: 7}}, map[uint32][32]byte{7: atOpen}, true},
		{"bound, no captured fd", noFd, []openOrder{{read: true, write: true, fanSeq: 7}}, map[uint32][32]byte{7: atOpen}, true},
		{"two opens bound to the same bytes", holds, []openOrder{{read: true, write: true, fanSeq: 7}, {read: true, write: true, fanSeq: 9}},
			map[uint32][32]byte{7: atOpen, 9: atOpen}, true},
		{"the open created the file", holds, []openOrder{{read: true, write: true, created: true, fanSeq: 7}}, map[uint32][32]byte{7: atOpen}, false},
		{"unbound", holds, []openOrder{{read: true, write: true}}, map[uint32][32]byte{7: atOpen}, false},
		{"one of two opens unbound", holds, []openOrder{{read: true, write: true, fanSeq: 7}, {read: true, write: true}},
			map[uint32][32]byte{7: atOpen}, false},
		{"two opens bound to different bytes", holds, []openOrder{{read: true, write: true, fanSeq: 7}, {read: true, write: true, fanSeq: 9}},
			map[uint32][32]byte{7: atOpen, 9: other}, false},
		{"a sequence the harvest does not hold", holds, []openOrder{{read: true, write: true, fanSeq: 8}}, map[uint32][32]byte{7: atOpen}, false},
		{"another reason", "path-replaced: another stable digest of this path in the same process", []openOrder{{read: true, write: true, fanSeq: 7}},
			map[uint32][32]byte{7: atOpen}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := ProcessInfo{ProcessID: 1, UnhashedOpens: []UnhashedOpen{{Path: path, Reason: c.reason}},
				openOrder: map[string][]openOrder{path: c.opens}}
			p.noteWriteOpen(path)
			procs := []ProcessInfo{p}
			mergeFanotifyDigests(procs, map[string][32]byte{path: other}, &fanotifyOrder{bound: c.bound})
			got := procs[0]
			kept := len(got.UnhashedOpens) == 1 && got.UnhashedOpens[0].Path == path
			credited := got.OpenedFiles[path][cryptoutil.DigestValue{Hash: crypto.SHA256}] == hex.EncodeToString(atOpen[:])
			if c.credit && (kept || !credited) {
				t.Fatalf("not credited its own open's digest: unhashed %+v, opened %v", got.UnhashedOpens, got.OpenedFiles[path])
			}
			if !c.credit && (!kept || got.OpenedFiles[path] != nil) {
				t.Fatalf("credited: unhashed %+v, opened %v", got.UnhashedOpens, got.OpenedFiles[path])
			}
			if c.credit && strings.HasPrefix(c.reason, reasonPathReplaced) {
				t.Fatal("a path-replaced read was credited")
			}
		})
	}
}
