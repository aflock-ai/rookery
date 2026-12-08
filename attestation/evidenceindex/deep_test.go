// jade:ring local

package evidenceindex

import (
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

// The deep and wide hostile shapes build in linear time. The test is a ratio, not
// a bound: each shape is built, validated and materialized at a quarter of its
// full size and at full size, in the same process, interleaved, best of three
// each, and the full-size time must stay under 8x the quarter-size time (linear
// is about 4x, quadratic about 16x). A loaded worker slows both sizes alike, so
// the ratio holds where an absolute bound (a multiple of json.Valid) did not: it
// failed a merge-queue mint at 28 to 46 s under load. TestBuildWorkScalesLinearly
// is the counter-based proof of the same property; this one watches the clock
// through the whole path a consumer runs (Build, Validate, Materialize).
//
// A ratio is vacuous when its baseline is too small to measure, so each shape is
// repeated inside the timed region until the quarter-size run takes at least
// minBaseline (the same repeat count is used at both sizes); a shape that cannot
// reach it fails the test instead of passing without checking anything. The
// repeat count is calibrated to three times the floor, and doubled again when
// the best-of-three still lands under it (measurePair). The garbage collector is off inside each timed sample (and a
// collection runs before it, outside the clock): it scans every
// goroutine stack in full each cycle, and a 10,000-deep walk has a stack that
// grows with the input, which adds depth-proportional work to the Go runtime's
// cost (not the tape's) and pushed a linear shape to 7.8x in one measurement.
//
// Equivalence with the decoder is checked once per shape at full size, untimed:
// that check builds path strings that grow with depth, so timing it would measure
// the test's own quadratic copying, not the tape.
func TestDeepShapesAreLinear(t *testing.T) {
	const (
		minBaseline = 5 * time.Millisecond
		maxRatio    = 8.0
		maxReps     = 4096
	)
	// GC is off only inside a timed sample (run below) and restored after it. A
	// soft memory limit is the backstop if one sample allocates more than its
	// share, and a sample that ends with a heap over maxHeap fails the test.
	const maxHeap = 1 << 30
	origGC := debug.SetGCPercent(-1)
	debug.SetGCPercent(origGC)
	prevLimit := debug.SetMemoryLimit(maxHeap)
	t.Cleanup(func() {
		debug.SetGCPercent(origGC)
		debug.SetMemoryLimit(prevLimit)
		runtime.GC()
	})
	var peak uint64
	// gcOff is true for the shapes with a deep stack, where the collector's stack
	// scans add depth-proportional work. It is false for the wide shape: with no
	// deep stack the collector costs it nothing, and measured with the collector
	// off the ratio rose from 4.9x to 10.6x (a heap that grows without collection
	// pays for fresh pages, which scales worse than the work).
	shapes := map[string]struct {
		full  int
		gcOff bool
		mk    func(n int) string
	}{
		"objects": {10000, true, func(n int) string { return strings.Repeat(`{"a":`, n) + "1" + strings.Repeat("}", n) }},
		"arrays":  {9999, true, func(n int) string { return strings.Repeat("[1,", n) + "1" + strings.Repeat("]", n) }},
		"mixed":   {5000, true, func(n int) string { return strings.Repeat(`{"a":[`, n) + "1" + strings.Repeat("]}", n) }},
		"dupkeys": {100000, false, func(n int) string { return "{" + strings.Repeat(`"a":1,`, n) + `"a":2}` }},
	}
	run := func(t *testing.T, src []byte, reps int, gcOff bool) time.Duration {
		t.Helper()
		runtime.GC() // outside the timed region: every sample starts from a collected heap
		if gcOff {
			debug.SetGCPercent(-1)
		}
		start := time.Now()
		for i := 0; i < reps; i++ {
			tp, err := BuildWith(src, Options{})
			if err != nil {
				debug.SetGCPercent(origGC)
				t.Fatal(err)
			}
			if err := tp.Validate(); err != nil {
				debug.SetGCPercent(origGC)
				t.Fatal(err)
			}
			_ = tp.Materialize()
		}
		d := time.Since(start)
		var m runtime.MemStats
		runtime.ReadMemStats(&m) // outside the timed region
		debug.SetGCPercent(origGC)
		peak = max(peak, m.HeapAlloc)
		if m.HeapAlloc > maxHeap {
			t.Fatalf("a timed sample ended with %d MiB of heap (%d repeats), over %d MiB", m.HeapAlloc>>20, reps, maxHeap>>20)
		}
		return d
	}
	for name, sh := range shapes {
		small, large := []byte(sh.mk(sh.full/4)), []byte(sh.mk(sh.full))
		check(t, large)
		reps, bestS, bestL := measurePair(func(isLarge bool, reps int) time.Duration {
			if isLarge {
				return run(t, large, reps, sh.gcOff)
			}
			return run(t, small, reps, sh.gcOff)
		}, minBaseline, maxReps)
		if bestS < minBaseline {
			t.Errorf("%s: the quarter-size baseline is %v after %d repeats, under %v: the ratio would be vacuous", name, bestS, reps, minBaseline)
			continue
		}
		ratio := float64(bestL) / float64(bestS)
		t.Logf("%s: x%d repeats, n=%d %v, n=%d %v, ratio %.1fx (linear ~4x, quadratic ~16x), gcOff=%v, peak HeapAlloc so far %d MiB", name, reps, sh.full/4, bestS, sh.full, bestL, ratio, sh.gcOff, peak>>20)
		if ratio > maxRatio {
			t.Errorf("%s: 4x the input took %.1fx the time (%v -> %v); linear is about 4x", name, ratio, bestS, bestL)
		}
	}
}

// buildWork builds src and returns deterministic work counters: records and
// index words written.
func buildWork(src []byte) (recs, kidx int) {
	b := &builder{src: src, recs: make([]uint32, 0, 64)}
	b.value(skipWS(src, 0))
	return len(b.recs), len(b.kidx)
}

// Linearity without a clock: doubling the depth (or the width) of a hostile
// shape must double the work counters, not square them. Records and index words
// are written once per node, so each ratio stays near 2 whatever the machine load.
func TestBuildWorkScalesLinearly(t *testing.T) {
	shapes := map[string]func(n int) string{
		"objects": func(n int) string { return strings.Repeat(`{"a":`, n) + "1" + strings.Repeat("}", n) },
		"arrays": func(n int) string {
			return strings.Repeat("[", n) + strings.Repeat("1,", 8*n) + "1" + strings.Repeat("]", n)
		},
		"mixed": func(n int) string { return strings.Repeat(`{"a":[`, n) + "1" + strings.Repeat("]}", n) },
		"wide":  func(n int) string { return "[" + strings.Repeat(`{"k":[1,2,3]},`, 8*n) + "1]" },
	}
	for name, mk := range shapes {
		var prev [2]int
		for step, n := range []int{1000, 2000, 4000} {
			r, k := buildWork([]byte(mk(n)))
			cur := [2]int{r, k}
			if step > 0 {
				for i, label := range []string{"records", "index words"} {
					if ratio := float64(cur[i]) / float64(prev[i]); ratio > 2.3 {
						t.Errorf("%s n=%d: %s grew %.2fx for a 2x larger input (%d -> %d)", name, n, label, ratio, prev[i], cur[i])
					}
				}
			}
			prev = cur
		}
	}
}

// chunkWork builds src with chunking and then does each thing a consumer can do
// to the tape (Validate, Materialize, a full Each/EachField walk that indexes
// every element), returning the bytes the chunk boundary scans read during the
// build and during each operation, across every child tape made along the way.
func chunkWork(t *testing.T, src []byte, min int) map[string]int {
	t.Helper()
	var sc int
	took := func() int { n := sc; sc = 0; return n }
	tp, err := BuildWith(src, Options{ChunkMinElems: min, scan: &sc})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{"build": took()}
	if err := tp.Validate(); err != nil {
		t.Fatal(err)
	}
	out["validate"] = took()
	_ = tp.Materialize()
	out["materialize"] = took()
	var walk func(r Ref)
	walk = func(r Ref) {
		r.Each(func(_ int, v Ref) bool { walk(v); return true })
		r.EachField(func(_ []byte, v Ref) bool { walk(v); return true })
	}
	walk(tp.Ref())
	out["walk"] = took()
	return out
}

// The chunk boundary scan reads a whole subtree per chunkable array, so it is
// the one place a hostile nest could go quadratic. maxChunkDepth is a budget
// spent once across the whole nesting, including across chunk boundaries (a
// child tape starts at its array's depth). Assert, with a counter and no clock,
// that during the build, Validate, Materialize and a full walk, each, no byte was
// scanned more than maxChunkDepth times, and that the total doubles when the input does.
func TestChunkScanWorkIsBoundedAcrossChildTapes(t *testing.T) {
	shapes := map[string]func(n int) string{
		"objects": func(n int) string { return strings.Repeat(`{"a":`, n) + "1" + strings.Repeat("}", n) },
		"arrays": func(n int) string {
			return strings.Repeat("[", n) + strings.Repeat("1,", 8*n) + "1" + strings.Repeat("]", n)
		},
		"mixed": func(n int) string { return strings.Repeat(`{"a":[`, n) + "1" + strings.Repeat("]}", n) },
		"wide":  func(n int) string { return "[" + strings.Repeat(`{"k":[1,2,3]},`, 8*n) + "1]" },
		"padded": func(n int) string {
			return strings.Repeat("[", n) + `"` + strings.Repeat("x", 64*n) + `"` + strings.Repeat("]", n)
		},
	}
	for name, mk := range shapes {
		for _, min := range []int{1, 64} {
			prev := 0
			for step, n := range []int{500, 1000, 2000} {
				src := []byte(mk(n))
				ops := chunkWork(t, src, min)
				sc := 0
				for op, bytes := range ops {
					sc += bytes
					if limit := (maxChunkDepth + 1) * len(src); bytes > limit {
						t.Errorf("%s min=%d n=%d: %s scanned %d bytes of a %d byte source, over %d passes", name, min, n, op, bytes, len(src), maxChunkDepth+1)
					}
				}
				if step > 0 && prev > 0 {
					if ratio := float64(sc) / float64(prev); ratio > 2.3 {
						t.Errorf("%s min=%d n=%d: scanned bytes grew %.2fx for a 2x larger input (%d -> %d)", name, min, n, ratio, prev, sc)
					}
				}
				prev = sc
			}
		}
	}
}

// #25266: the "mixed" shape failed a loaded mint with a 4.6 ms baseline after
// calibration. Calibration is one sample, so a single slow one (a stall on a
// busy worker) stops the doubling early, and the best-of-three that follows on
// a quieter moment lands under the floor. measurePair must keep doubling the
// repeat count until the best-of-three baseline itself clears the floor.
func TestMeasurePairRecalibratesAVacuousBaseline(t *testing.T) {
	const floor = 5 * time.Millisecond
	calls := 0
	// The quarter-size run costs 1 ms a repeat, except that the very first
	// sample, the calibration, stalls for 100 ms. The full-size run is 4x.
	sample := func(large bool, reps int) time.Duration {
		calls++
		d := time.Duration(reps) * time.Millisecond
		if calls == 1 {
			return 100 * time.Millisecond
		}
		if large {
			return 4 * d
		}
		return d
	}
	reps, bestS, bestL := measurePair(sample, floor, 4096)
	if bestS < floor {
		t.Fatalf("measurePair returned a %v baseline at %d repeats, under the %v floor", bestS, reps, floor)
	}
	if reps != 8 || bestL != 4*bestS {
		t.Errorf("reps=%d bestS=%v bestL=%v, want 8 repeats and a 4x large sample", reps, bestS, bestL)
	}

	// A shape that never reaches the floor stops at maxReps rather than
	// looping, and its baseline stays under the floor for the caller to fail.
	never := func(bool, int) time.Duration { return time.Microsecond }
	if reps, bestS, _ := measurePair(never, floor, 64); reps != 64 || bestS >= floor {
		t.Errorf("a shape that cannot reach the floor: reps=%d bestS=%v, want 64 and under %v", reps, bestS, floor)
	}
}

// measurePair finds a repeat count at which the quarter-size sample is
// measurable, then takes the best of three samples at each size with that
// count, interleaved. Calibration aims at three times minBaseline from one
// sample; when a slow sample ended it early and the best-of-three baseline
// lands under minBaseline anyway, the count doubles and the pair is measured
// again (#25266). It stops at maxReps; a baseline still under the floor there
// is the caller's to fail.
func measurePair(sample func(large bool, reps int) time.Duration, minBaseline time.Duration, maxReps int) (reps int, bestS, bestL time.Duration) {
	reps = 1
	for sample(false, reps) < 3*minBaseline && reps < maxReps {
		reps = min(reps*2, maxReps)
	}
	for {
		bestS, bestL = time.Duration(1<<62), time.Duration(1<<62)
		for i := 0; i < 3; i++ {
			bestS = min(bestS, sample(false, reps))
			bestL = min(bestL, sample(true, reps))
		}
		if bestS >= minBaseline || reps >= maxReps {
			return reps, bestS, bestL
		}
		reps = min(reps*2, maxReps)
	}
}
