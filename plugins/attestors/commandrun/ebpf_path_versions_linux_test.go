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
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// Without fanotify, the eBPF hasher is what sees a name lead to other bytes:
// the same process's two stable hashes of one path differ. The first digest is
// kept, and the read of the other bytes is an unhashed open, not hidden behind
// it (it used to leave only a SyscallEvent).
func TestASecondStableHashOfAPathWithOtherBytesIsAnUnhashedOpen(t *testing.T) {
	const p = "/w/swapped"
	pctx := newDigestTestContext(t)
	ev := &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1, Path: p}
	first := ebpf.HashResult{Path: p, Status: ebpf.TOCTOUStable, Digest: cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}}
	second := ebpf.HashResult{Path: p, Status: ebpf.TOCTOUStable, Digest: cryptoutil.DigestSet{{Hash: crypto.SHA256}: "bb"}}
	recordEBPFOpenat(pctx, ev, first)
	recordEBPFOpenat(pctx, ev, first) // the same bytes again: nothing to report
	procs := pctx.procInfoArray()
	if n := len(procs[0].UnhashedOpens); n != 0 {
		t.Fatalf("a repeated read of the same bytes became unhashed: %+v", procs[0].UnhashedOpens)
	}
	recordEBPFOpenat(pctx, ev, second)
	procs = pctx.procInfoArray()
	if got := firstHex(procs[0].OpenedFiles[p]); got != "aa" {
		t.Fatalf("OpenedFiles[%s] = %s, want the first digest kept", p, got)
	}
	if total, _, _ := countUnhashedOpens(procs); total != 1 {
		t.Fatalf("countUnhashedOpens total = %d, want 1: %+v", total, procs[0].UnhashedOpens)
	}
}

// A stable eBPF hash is of the open's own inode (the hasher checks the file it
// read against the event's dev and ino), so the record keeps that inode beside
// the digest.
func TestAStableEBPFHashRecordsTheInodeItWasHashedFrom(t *testing.T) {
	pctx := newDigestTestContext(t)
	ev := &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1, Path: "/w/a", Dev: 0x801, Ino: 42, Gen: 3}
	recordEBPFOpenat(pctx, ev, ebpf.HashResult{Path: "/w/a", Status: ebpf.TOCTOUStable, Digest: cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}})
	if got, ok := pctx.procInfoArray()[0].digestFrom["/w/a"]; !ok || got.dev != 0x801 || got.ino != 42 {
		t.Fatalf("digestFrom = %+v (%v), want the open's inode", got, ok)
	}
}
