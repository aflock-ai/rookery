// jade:ring local

package evidenceindex

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestDeepShapesAreLinear(t *testing.T) {
	shapes := map[string]string{
		"objects": strings.Repeat(`{"a":`, 10000) + "1" + strings.Repeat("}", 10000),
		"arrays":  strings.Repeat("[1,", 9999) + "1" + strings.Repeat("]", 9999),
		"mixed":   strings.Repeat(`{"a":[`, 5000) + "1" + strings.Repeat("]}", 5000),
		"dupkeys": "{" + strings.Repeat(`"a":1,`, 100000) + `"a":2}`,
	}
	for name, s := range shapes {
		// Coarse backstop only: TestBuildWorkScalesLinearly proves linearity with
		// work counters. This catches a gross blow-up (quadratic is 10^5 times a
		// json.Valid pass here) and stays loose enough for a loaded worker, where
		// a linear walk has been measured at 40 to 3,700 times.
		v := time.Now()
		json.Valid([]byte(s))
		base := max(time.Since(v), time.Millisecond)
		start := time.Now()
		check(t, []byte(s))
		d := time.Since(start)
		t.Logf("%s: %v, %.0fx json.Valid", name, d, float64(d)/float64(base))
		if d > 30000*base {
			t.Errorf("%s took %v, %.0fx a json.Valid pass", name, d, float64(d)/float64(base))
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
