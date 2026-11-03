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
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// fanotify's one digest of a multi-file name is what the read may not be of:
// the merge's promotion of unhashed opens to fanotify digests leaves a
// path-replaced open unhashed.
func TestTheFanotifyMergeKeepsAPathReplacedOpenUnhashed(t *testing.T) {
	const swapped = "/w/swapped"
	d := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}
	procs := []ProcessInfo{{ProcessID: 10, OpenedFiles: map[string]cryptoutil.DigestSet{swapped: d}}}
	markMultiFileReads(procs, map[string]bool{swapped: true}, fanotifyReuse{})
	mergeFanotifyDigests(procs, map[string][32]byte{swapped: sha256.Sum256([]byte("b"))}, nil)
	if total, _, _ := countUnhashedOpens(procs); total != 1 {
		t.Fatalf("countUnhashedOpens total = %d after the merge, want 1: %+v", total, procs[0].UnhashedOpens)
	}
}

// The merge records the file fanotify's digest was hashed from beside it, so
// a reader that opened that file needs no gap.
func TestTheFanotifyMergeRecordsTheHashedFile(t *testing.T) {
	const name = "/w/out"
	procs := []ProcessInfo{{ProcessID: 10, OpenedFiles: map[string]cryptoutil.DigestSet{name: nil}}}
	procs[0].OpenedFiles[name] = cryptoutil.DigestSet{{Hash: crypto.SHA256}: "old"}
	order := &fanotifyOrder{digestFiles: map[string]fileID{name: {dev: 1, ino: 11}}}
	mergeFanotifyDigests(procs, map[string][32]byte{name: sha256.Sum256([]byte("new"))}, order)
	if got, ok := procs[0].digestFrom[name]; !ok || got.dev != 1 || got.ino != 11 {
		t.Fatalf("digestFrom[%s] = %+v (%v), want fanotify's file", name, got, ok)
	}
}
