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
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// #18197: a read of a reused inode number (gcc's deleted temporaries on
// ext4) whose every open is bound to the fanotify permission event it was
// hashed for, with that event's digest the one recorded, is no path-replaced
// gap: the handler hashed that very open. Anything less than every read bound
// to the recorded bytes leaves it to the identity check, and so a gap.
func TestAReadBoundToItsDigestIsNoGapWhenItsNumberWasReused(t *testing.T) {
	built := sha256.Sum256([]byte("temporary 3\n"))
	other := sha256.Sum256([]byte("an outsider's bytes\n"))
	from := fileID{dev: 66306, ino: 31442260} // ext4: no generation trusted
	reusedNumber := map[[2]uint64]bool{{from.dev, from.ino}: true}
	for _, c := range []struct {
		name    string
		opens   []openOrder
		bound   map[uint32][32]byte
		wantGap bool
	}{
		{"every read bound to the digest", []openOrder{{read: true, id: from, fanSeq: 7}}, map[uint32][32]byte{7: built}, false},
		{"two reads, both bound to it", []openOrder{{read: true, id: from, fanSeq: 7}, {read: true, id: from, fanSeq: 9}},
			map[uint32][32]byte{7: built, 9: built}, false},
		{"a read not bound", []openOrder{{read: true, id: from}}, map[uint32][32]byte{7: built}, true},
		{"one of two reads not bound", []openOrder{{read: true, id: from, fanSeq: 7}, {read: true, id: from}},
			map[uint32][32]byte{7: built}, true},
		{"bound to other bytes", []openOrder{{read: true, id: from, fanSeq: 7}}, map[uint32][32]byte{7: other}, true},
		{"bound to a sequence the harvest does not hold", []openOrder{{read: true, id: from, fanSeq: 8}}, map[uint32][32]byte{7: built}, true},
		{"no binding harvested at all", []openOrder{{read: true, id: from, fanSeq: 7}}, nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := ProcessInfo{
				ProcessID:   1,
				OpenedFiles: map[string]cryptoutil.DigestSet{"/tmp/cc3.s": {{Hash: crypto.SHA256}: hex.EncodeToString(built[:])}},
				openOrder:   map[string][]openOrder{"/tmp/cc3.s": c.opens},
				digestFrom:  map[string]fileID{"/tmp/cc3.s": from},
			}
			procs := []ProcessInfo{p}
			markMultiFileReads(procs, nil, fanotifyReuse{numbers: reusedNumber, bound: c.bound})
			gap := false
			for _, u := range procs[0].UnhashedOpens {
				if u.Path == "/tmp/cc3.s" && strings.HasPrefix(u.Reason, reasonPathReplaced) {
					gap = true
				}
			}
			if gap != c.wantGap {
				t.Fatalf("path-replaced gap = %v, want %v (unhashed %+v)", gap, c.wantGap, procs[0].UnhashedOpens)
			}
		})
	}
}

// A binding counts only for reads: a process that only wrote the path is
// judged as before, and a process with no read open is not bound.
func TestReadsBoundToNeedsAReadOpen(t *testing.T) {
	d := sha256.Sum256([]byte("x"))
	p := ProcessInfo{
		OpenedFiles: map[string]cryptoutil.DigestSet{"/w/x": {{Hash: crypto.SHA256}: hex.EncodeToString(d[:])}},
		openOrder:   map[string][]openOrder{"/w/x": {{write: true, fanSeq: 3}}},
	}
	if p.readsBoundTo("/w/x", map[uint32][32]byte{3: d}) {
		t.Fatal("a path with no read open was taken as bound")
	}
}
