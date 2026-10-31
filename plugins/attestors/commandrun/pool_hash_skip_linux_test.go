// jade:ring local
// Copyright 2026 TestifySec, Inc.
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

// Measured 2026-10-12 on a 300-file C build (x86, kernel 7.0): 72% of
// cilock's CPU was SHA-256 in the eBPF hasher pool, hashing 24147 opens of
// 76 distinct files, while fanotify had already hashed each file once
// (252 events) at open-permission time and its digest overwrote the pool's
// at merge. The pool's hash is kept only where fanotify has nothing: an
// unsupported mount, a queue overflow, a cap hit.

type fakeFanotify map[string]bool

func (f fakeFanotify) HasDigest(p string) bool { return f[p] }

func TestPoolHash_DefersToAFanotifyDigest(t *testing.T) {
	fan := fakeFanotify{"/usr/include/stdio.h": true}
	if !fanotifyHoldsDigest(fan, "/usr/include/stdio.h") {
		t.Fatal("fanotify holds the digest and the pool would hash it again")
	}
	if fanotifyHoldsDigest(fan, "/tmp/ccAbC123.s") {
		t.Fatal("fanotify never saw this path and the pool would skip it")
	}
	if fanotifyHoldsDigest(nil, "/usr/include/stdio.h") {
		t.Fatal("no fanotify session and the pool would skip hashing")
	}
}

func TestPoolHash_SkippedOpenIsPromotedByTheMerge(t *testing.T) {
	// The skip records the open the same way the no-fd branch does: an
	// UnhashedOpen naming fanotify, which mergeFanotifyDigests promotes to
	// an OpenedFiles entry with fanotify's digest. Nothing is lost.
	pctx := newDigestTestContext(t)
	ev := &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1, Path: "/usr/include/stdio.h"}
	recordEBPFOpenat(pctx, ev, fanotifyAuthoritativeResult(ev.Path))
	procs := pctx.procInfoArray()
	if len(procs) != 1 || len(procs[0].UnhashedOpens) != 1 || procs[0].UnhashedOpens[0].Path != ev.Path {
		t.Fatalf("skipped open not recorded as a fanotify placeholder: %+v", procs)
	}
	touched, only, _ := mergeFanotifyDigests(procs, map[string][32]byte{ev.Path: {7}}, nil)
	if touched != 1 || len(only) != 0 {
		t.Fatalf("merge touched %d, fanotify-only %v; the placeholder was not promoted", touched, only)
	}
	if ds := procs[0].OpenedFiles[ev.Path]; ds == nil {
		t.Fatal("after the merge the open has no digest")
	}
	if len(procs[0].UnhashedOpens) != 0 {
		t.Fatalf("placeholder still listed as unhashed after the merge: %+v", procs[0].UnhashedOpens)
	}
}
