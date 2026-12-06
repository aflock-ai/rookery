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
	"fmt"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// dedupPass records k distinct opens that did not hash, then makes one more
// open of each (all dedup hits). It returns the time per dedup event and the
// UnhashedOpens entries the dedups examined, per event.
func dedupPass(t testing.TB, k int) (time.Duration, float64) {
	pctx := newEBPFPctx()
	ev := &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1}
	// A process past its first events: /proc enrichment is done, so each open
	// costs what the record path itself costs (as it does mid-build).
	rec := pctx.getProcInfo(processOf(ev.PID, ev.TGID))
	rec.Comm, rec.Environ, rec.Cmdline = "python3", "HOME=/w", "python3 build.py"
	rec.ExeDigest = cryptoutil.DigestSet{{Hash: crypto.SHA256}: "ee"}
	paths := make([]string, k)
	for i := range paths {
		paths[i] = fmt.Sprintf("/w/d%d/f%d", i%64, i)
		ev.Path = paths[i]
		if got := recordEBPFOpenat(pctx, ev, ebpf.HashResult{Path: paths[i], Status: ebpf.TOCTOUMissing, Reason: "file removed before hash"}); got != recordOutcomeUnhashedAdded {
			t.Fatalf("first open of %s: outcome %v, want a new unhashed entry", paths[i], got)
		}
	}
	examined := func() (n int) {
		for _, x := range pctx.unhashedIdx {
			n += x.examined
		}
		return n
	}
	before := examined()
	start := time.Now()
	for _, p := range paths {
		ev.Path = p
		if got := recordEBPFOpenat(pctx, ev, ebpf.HashResult{Path: p, Status: ebpf.TOCTOUMissing, Reason: "file removed before hash"}); got != recordOutcomeSilentByDedup {
			t.Fatalf("second open of %s: outcome %v, want a dedup", p, got)
		}
	}
	per := time.Since(start) / time.Duration(k)
	perExamined := float64(examined()-before) / float64(k)
	if n := len(pctx.procInfoArray()[0].UnhashedOpens); n != k {
		t.Fatalf("UnhashedOpens = %d entries, want %d (one per path)", n, k)
	}
	return per, perExamined
}

// perffz P3 (2026-11-07): the dedup of an unhashed open scanned every unhashed
// open of the process, so one process's per-open cost grew with how many
// distinct paths it had failed to hash (1M opens: 74 s of tracer time at 5k
// files, 232 s at 80k, 73% of the dispatcher in the scan). The per-event work
// must not depend on that count.
//
// The test counts the UnhashedOpens entries a dedup examines instead of timing
// it. Wall-clock cannot tell the two apart: a 16k-path record's maps fall out
// of cache, which alone made 16x the paths cost 8.9x per event on the rocky8
// kernel-matrix guest (#24624), and a scan at these sizes costs about 14x. The
// count is exact: one entry per dedup with the index, the record's whole slice
// with a scan, and every entry again with a per-event rebuild. A dedup that
// skipped the index entirely would count 0, which fails too.
// BenchmarkUnhashedOpenDedup keeps the wall-clock number.
func TestUnhashedOpenDedupCostDoesNotGrowWithDistinctPaths(t *testing.T) {
	for _, k := range []int{1000, 16000} {
		_, per := dedupPass(t, k)
		t.Logf("%d distinct unhashed paths: %.3f entries examined per dedup", k, per)
		switch {
		case per < 1:
			// Every dedup here is a hit, so the index found at least the entry
			// it returned; none examined means the dedup bypassed the index and
			// this count measured nothing.
			t.Errorf("a dedup at %d distinct unhashed paths examined %.3f entries per event, want at least 1: the dedup did not go through the index", k, per)
		case per > 2:
			t.Errorf("a dedup at %d distinct unhashed paths examined %.1f entries per event, want at most 2: it scales with the paths, not the events", k, per)
		}
	}
}

func BenchmarkUnhashedOpenDedup(b *testing.B) {
	for _, k := range []int{1000, 16000, 64000} {
		b.Run(fmt.Sprintf("paths=%d", k), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				per, _ := dedupPass(b, k)
				b.ReportMetric(float64(per.Nanoseconds()), "ns/dedup")
			}
		})
	}
}
