// jade:ring local

package regoc

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// FuzzJoinVsTopdown draws a join policy and an input from the fuzzed bytes and
// requires the compiled answer to equal topdown's, deny set for deny set.
// Run it for as long as you like: jade test --go --fuzz 30m (a mismatch is
// saved under testdata/fuzz and fails the run). It covers the three shapes the
// join recognizes (key column 0, 1 or 2; either operand order; a comparison or
// none after the equality; a third nested scan; an extra statement that must
// defeat the recognizer) over every key spelling in the adversarial lists.
func FuzzJoinVsTopdown(f *testing.F) {
	for s := uint64(0); s < 24; s++ {
		f.Add(s, uint8(s*7), uint8(s))
	}
	var mu sync.Mutex
	progs := map[string]*Program{}
	f.Fuzz(func(t *testing.T, seed uint64, n uint8, mix uint8) {
		rng := rand.New(rand.NewSource(int64(seed)))
		src, key := fuzzPolicy(rng)
		mods := []Module{{Name: "f.rego", Source: src}}
		eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
		mu.Lock()
		prog := progs[src]
		if prog == nil {
			prog = mustCompile(t, mods, eps)
			progs[src] = prog
		}
		mu.Unlock()
		checkParity(t, prog, parityCase{name: fmt.Sprintf("seed=%d n=%d mix=%d key=%d\n%s", seed, n, mix, key, src), mods: mods, eps: eps, input: fuzzInput(rng, int(n)%64, mix)})
	})
}

func fuzzPolicy(rng *rand.Rand) (string, int) {
	key := rng.Intn(3)
	cmp := []string{"", "a[2] < b[2]", "a[2] != b[2]", "a[2] == b[2]", "a[0] <= b[0]",
		"a[2] > b[2]", "a[2] >= b[2]", "b[2] < a[2]", "b[1] <= a[1]", "a[1] != b[1]", "b[0] > a[0]", "x := a[2]; y := b[2]; x < y",
		"a[2] < b[2]; a[1] != b[1]"}[rng.Intn(13)]
	l, r := fmt.Sprintf("a[%d]", key), fmt.Sprintf("b[%d]", key)
	if rng.Intn(2) == 0 {
		l, r = r, l
	}
	var b strings.Builder
	b.WriteString("package t.join\n\nsrc[x] { x := input.rows[_] }\n\ndeny[msg] {\n\ta := src[_]\n\tb := src[_]\n")
	if rng.Intn(6) == 0 {
		b.WriteString("\tcount(a) > 0\n") // defeats the recognizer: must still agree
	}
	fmt.Fprintf(&b, "\t%s == %s\n", l, r)
	if rng.Intn(4) == 0 {
		fmt.Fprintf(&b, "\tc := src[_]\n\tb[%d] == c[%d]\n", key, key)
	}
	if cmp != "" {
		fmt.Fprintf(&b, "\t%s\n", cmp)
	}
	b.WriteString("\tmsg := sprintf(\"%v|%v\", [a, b])\n}\n")
	return b.String(), key
}

func fuzzInput(rng *rand.Rand, n int, mix uint8) string {
	pool := hashableKeys
	switch mix % 3 {
	case 1:
		pool = unhashableKeys
	case 2:
		pool = append(append([]string{}, hashableKeys...), unhashableKeys...)
	}
	// a small sub-pool makes duplicates likely
	if k := 1 + rng.Intn(len(pool)); mix%2 == 0 {
		pool = pool[:k]
	}
	var rows []string
	for i := 0; i < n; i++ {
		switch rng.Intn(15) {
		case 0:
			rows = append(rows, pool[rng.Intn(len(pool))])
		case 1:
			rows = append(rows, fmt.Sprintf("[%s]", pool[rng.Intn(len(pool))]))
		default:
			rows = append(rows, fmt.Sprintf("[%s,%s,%s]", pool[rng.Intn(len(pool))], pool[rng.Intn(len(pool))], pool[rng.Intn(len(pool))]))
		}
	}
	return rowsInput(rows)
}

// TestJoinFuzzTimed is the long run: it reads "<seconds> <seed>" from the
// untracked file testdata/join_fuzz_budget.txt (absent means skip, so the
// ring never runs it), draws policies and inputs on every core until the time
// is up, and logs cumulative executions and mismatches.
//
//	echo "3600 42" > subtrees/rookery/attestation/policy/regoc/testdata/join_fuzz_budget.txt
//	jade remote test --tests-only --service rookery --packages ./policy/regoc --run TestJoinFuzzTimed -v --count=1 --timeout 90m
func TestJoinFuzzTimed(t *testing.T) {
	raw, err := os.ReadFile("testdata/join_fuzz_budget.txt")
	if err != nil {
		t.Skip("no testdata/join_fuzz_budget.txt")
	}
	var secs int
	var seed int64
	if _, err := fmt.Sscan(string(raw), &secs, &seed); err != nil {
		t.Fatalf("bad budget file: %v", err)
	}
	// Different workers given the same budget file explore different streams.
	host, _ := os.Hostname()
	for _, c := range host {
		seed = seed*31 + int64(c)
	}
	deadline := time.Now().Add(time.Duration(secs) * time.Second)
	var execs, narrowed0 atomic.Int64
	narrowed0.Store(joinStats.narrowed.Load())
	var mu sync.Mutex
	progs := map[string]*Program{}
	workers := min(runtime.GOMAXPROCS(0), 8) // a shared mint worker: do not take every core
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(seed*1000003 + int64(w)))
			for time.Now().Before(deadline) && !t.Failed() {
				s := rng.Int63()
				prng := rand.New(rand.NewSource(s))
				src, key := fuzzPolicy(prng)
				mods := []Module{{Name: "f.rego", Source: src}}
				eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
				mu.Lock()
				prog := progs[src]
				if prog == nil {
					p, err := Compile(context.Background(), mods, eps, nil)
					if err != nil || !p.Supports() {
						mu.Unlock()
						t.Errorf("compile %v: %s", err, src)
						return
					}
					prog = p
					progs[src] = p
				}
				mu.Unlock()
				n, mix := rng.Intn(64), uint8(rng.Intn(256))
				checkParity(t, prog, parityCase{name: fmt.Sprintf("seed=%d n=%d mix=%d key=%d\n%s", s, n, mix, key, src), mods: mods, eps: eps, input: fuzzInput(prng, n, mix)})
				execs.Add(1)
			}
		}(w)
	}
	wg.Wait()
	t.Logf("JOINFUZZ seed=%d workers=%d seconds=%d execs=%d distinct_policies=%d narrowed_scans=%d fallback_scans=%d mismatches=%v",
		seed, workers, secs, execs.Load(), len(progs), joinStats.narrowed.Load()-narrowed0.Load(), joinStats.nested.Load(), t.Failed())
}
