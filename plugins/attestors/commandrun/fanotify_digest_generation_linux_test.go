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
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// gccTempRead is the shape #17697 measured on mint-x86-2: `as` read
// /tmp/ccneJ5rt.s (dev 66306 ino 31442260 gen 1247236728), cc1 having
// written it; the inode number then went to the next compile's temporary
// under another name, so fanotify reports it reused (ReusedInodeNumbers).
// fanotify's digest of the name was hashed from the descriptor `as` opened.
const (
	gccTemp = "/tmp/ccneJ5rt.s"
	gccDev  = 66306
	gccIno  = 31442260
	gccGen  = 1247236728
)

func gccReader(openGen uint32) ProcessInfo {
	p := ProcessInfo{ProcessID: 2109999, UnhashedOpens: []UnhashedOpen{{Path: gccTemp}}}
	p.noteOpenOrder(gccTemp, openOrder{ts: 1, tid: 2109999, read: true, id: fileID{dev: gccDev, ino: gccIno, gen: openGen}})
	return p
}

func pathReplacedOpens(p ProcessInfo) []UnhashedOpen {
	var out []UnhashedOpen
	for _, u := range p.UnhashedOpens {
		if strings.HasPrefix(u.Reason, reasonPathReplaced) {
			out = append(out, u)
		}
	}
	return out
}

func mergeAndMark(procs []ProcessInfo, order *fanotifyOrder) {
	mergeFanotifyDigests(procs, map[string][32]byte{gccTemp: sha256.Sum256([]byte("\t.file \"x.c\"\n"))}, order)
	markMultiFileReads(procs, multiFilePaths(procs, order.multiFilePaths()), fanotifyReuse{
		paths:    order.reusedInodePaths(),
		numbers:  order.reusedInodeNumbers(),
		overflow: order.identityTrackingOverflowed(),
	})
}

// The gcc temporary's read is the file fanotify hashed: same dev, ino and
// generation. A number reused under other names says nothing about this one,
// so the read carries fanotify's digest and is no gap.
func TestAReadOfTheHashedFileIsNoGapWhenItsNumberWasReusedElsewhere(t *testing.T) {
	procs := []ProcessInfo{gccReader(gccGen)}
	order := &fanotifyOrder{
		digestFiles:   map[string]fileID{gccTemp: {dev: gccDev, ino: gccIno, gen: gccGen}},
		reusedNumbers: map[[2]uint64]bool{{gccDev, gccIno}: true},
	}
	mergeAndMark(procs, order)
	if got := pathReplacedOpens(procs[0]); len(got) != 0 {
		t.Fatalf("a read of the very file fanotify hashed is a path-replaced gap: %+v", got)
	}
	if procs[0].OpenedFiles[gccTemp][cryptoutil.DigestValue{Hash: crypto.SHA256}] == "" {
		t.Fatalf("the read carries no digest: %+v", procs[0])
	}
}

// What the generation must not relax. Each case is a read that may not be of
// the file fanotify's digest is of, and stays a path-replaced gap.
func TestAReadTheGenerationCannotTieToTheDigestStaysAGap(t *testing.T) {
	reused := map[[2]uint64]bool{{gccDev, gccIno}: true}
	hashed := fileID{dev: gccDev, ino: gccIno, gen: gccGen}
	for _, tc := range []struct {
		name    string
		openGen uint32
		order   *fanotifyOrder
	}{
		{
			// The number's other file: the read reached another generation.
			name:    "another generation",
			openGen: gccGen + 1,
			order:   &fanotifyOrder{digestFiles: map[string]fileID{gccTemp: hashed}, reusedNumbers: reused},
		},
		{
			// fanotify could not read a generation from the descriptor.
			name:    "digest generation unknown",
			openGen: gccGen,
			order:   &fanotifyOrder{digestFiles: map[string]fileID{gccTemp: {dev: gccDev, ino: gccIno}}, reusedNumbers: reused},
		},
		{
			// The outsider: it unlinked the build's temporary, created its own
			// file under the name on the freed number, and set the
			// generation to the build's (FS_IOC_SETVERSION, ext4 without
			// metadata_csum). The generations agree, but fanotify saw the name
			// lead to two files by birth time, so its generation vouches for
			// nothing under that name.
			name:    "the name led to two files (forged generation)",
			openGen: gccGen,
			order: &fanotifyOrder{
				digestFiles: map[string]fileID{gccTemp: hashed}, reusedNumbers: reused,
				multiFile: map[string]bool{gccTemp: true}, reusedNumber: map[string]bool{gccTemp: true},
			},
		},
		{
			name:    "the name reused its number (fanotify, by birth time)",
			openGen: gccGen,
			order: &fanotifyOrder{
				digestFiles: map[string]fileID{gccTemp: hashed}, reusedNumbers: reused,
				reusedNumber: map[string]bool{gccTemp: true},
			},
		},
		{
			// Past its cap fanotify stopped tracking identities: any name may
			// have led to two files it did not see.
			name:    "identity tracking overflowed",
			openGen: gccGen,
			order:   &fanotifyOrder{digestFiles: map[string]fileID{gccTemp: hashed}, reusedNumbers: reused, identityOverflow: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			procs := []ProcessInfo{gccReader(tc.openGen)}
			mergeAndMark(procs, tc.order)
			if got := pathReplacedOpens(procs[0]); len(got) != 1 {
				t.Fatalf("path-replaced opens = %+v, want one", got)
			}
		})
	}
}
