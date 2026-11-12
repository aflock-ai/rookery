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

// dedupPass records k distinct opens that did not hash, then times one more
// open of each (all dedup hits). It returns the time per dedup event.
func dedupPass(t testing.TB, k int) time.Duration {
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
	start := time.Now()
	for _, p := range paths {
		ev.Path = p
		if got := recordEBPFOpenat(pctx, ev, ebpf.HashResult{Path: p, Status: ebpf.TOCTOUMissing, Reason: "file removed before hash"}); got != recordOutcomeSilentByDedup {
			t.Fatalf("second open of %s: outcome %v, want a dedup", p, got)
		}
	}
	per := time.Since(start) / time.Duration(k)
	if n := len(pctx.procInfoArray()[0].UnhashedOpens); n != k {
		t.Fatalf("UnhashedOpens = %d entries, want %d (one per path)", n, k)
	}
	return per
}

// perffz P3 (2026-11-07): the dedup of an unhashed open scanned every unhashed
// open of the process, so one process's per-open cost grew with how many
// distinct paths it had failed to hash (1M opens: 74 s of tracer time at 5k
// files, 232 s at 80k, 73% of the dispatcher in the scan). The per-event cost
// must not depend on that count. A scan makes 16x the paths cost ~16x per event;
// the bound below (8x, best of 7) leaves room for cache effects and a
// contended host, which pushed it to 4.2x in the merge queue ring.
func TestUnhashedOpenDedupCostDoesNotGrowWithDistinctPaths(t *testing.T) {
	if testing.Short() {
		t.Skip("timing comparison")
	}
	best := func(k int) time.Duration {
		b := time.Duration(1 << 62)
		for i := 0; i < 7; i++ {
			if d := dedupPass(t, k); d < b {
				b = d
			}
		}
		return b
	}
	small, large := best(1000), best(16000)
	if ratio := float64(large) / float64(small); ratio > 8 {
		t.Fatalf("per-event dedup cost %v at 16k distinct unhashed paths vs %v at 1k (%.1fx): it scales with the paths, not the events", large, small, ratio)
	}
}

func BenchmarkUnhashedOpenDedup(b *testing.B) {
	for _, k := range []int{1000, 16000, 64000} {
		b.Run(fmt.Sprintf("paths=%d", k), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				b.ReportMetric(float64(dedupPass(b, k).Nanoseconds()), "ns/dedup")
			}
		})
	}
}
