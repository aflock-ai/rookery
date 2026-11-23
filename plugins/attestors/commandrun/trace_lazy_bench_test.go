// jade:ring local

package commandrun

import (
	"encoding/json"
	"flag"
	"math/rand"
	"os"
	"runtime"
	"strconv"
	"testing"
)

// benchCompanion is a synthetic v0.3 skeleton and companion of procs processes
// (150000 is about 41 MiB, the size #19947 quotes). It is built once per run.
func benchCompanion(tb testing.TB, procs int) (*SkeletonDecoder, []byte) {
	tb.Helper()
	rc := genRun(rand.New(rand.NewSource(1)), procs, true)
	rc.traceSplitThreshold = 1024
	if err := rc.splitTraceIfLarge(); err != nil || rc.traceOut == nil {
		tb.Fatalf("split: %v", err)
	}
	skel, body := rc.traceOut.skeleton, rc.traceOut.body
	d := newSkeletonDecoder()
	if err := json.Unmarshal(skel, d); err != nil {
		tb.Fatal(err)
	}
	return d, body
}

func benchProcs() int {
	if v, err := strconv.Atoi(os.Getenv("VB_PROCS")); err == nil && v > 0 {
		return v
	}
	return 150000
}

// BenchmarkHydrateTrace is the typed arm: decode the companion into structs and
// marshal the policy view, what the verifier did before lazy hydration.
func BenchmarkHydrateTrace(b *testing.B) {
	d, body := benchCompanion(b, benchProcs())
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		run, err := d.HydrateTrace(body)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := json.Marshal(run); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkHydrateTraceLazy is the streaming arm: the same checks, the same
// view bytes, no typed structs.
func BenchmarkHydrateTraceLazy(b *testing.B) {
	d, body := benchCompanion(b, benchProcs())
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := d.HydrateTraceLazy(body); err != nil {
			b.Fatal(err)
		}
	}
}

// TestHydrateBenchPair runs both benchmarks and logs their results, for
// runners that pass -run but not -bench (jade remote test). Selected only by
// exactly this name: the ring never runs it, and a laptop's numbers are not
// results.
//
//	-run '^TestHydrateBenchPair$' -v   (VB_PROCS sets the process count)
func TestHydrateBenchPair(t *testing.T) {
	if f := flag.Lookup("test.run"); f == nil || f.Value.String() != "^TestHydrateBenchPair$" {
		t.Skip("selected only by name")
	}
	_, body := benchCompanion(t, benchProcs())
	t.Logf("companion %.1f MiB, %d processes, GOOS=%s GOARCH=%s", float64(len(body))/(1<<20), benchProcs(), runtime.GOOS, runtime.GOARCH)
	for i := 0; i < 3; i++ {
		typed := testing.Benchmark(BenchmarkHydrateTrace)
		lazy := testing.Benchmark(BenchmarkHydrateTraceLazy)
		if typed.N == 0 || lazy.N == 0 {
			t.Fatal("a benchmark arm failed (N=0); the ratio below would be meaningless")
		}
		t.Logf("typed %v %v", typed, typed.MemString())
		t.Logf("lazy  %v %v", lazy, lazy.MemString())
		t.Logf("lazy/typed wall ratio %.2f", float64(lazy.NsPerOp())/float64(typed.NsPerOp()))
	}
}
