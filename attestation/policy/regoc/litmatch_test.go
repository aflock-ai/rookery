// jade:ring local

package regoc

import (
	"math/rand"
	"regexp"
	"testing"
)

// The specialized matcher must agree with RE2 on every string over a small
// alphabet that contains the literal's own characters and its boundaries.
func TestLiteralMatcherAgreesWithRE2(t *testing.T) {
	pats := []string{`(^|/)src/`, `^src/`, `src/`, `(^|/)a-b_c/`, `(^|/)x`, `abc`}
	alpha := []byte("src/ab-_c.xé")
	rng := rand.New(rand.NewSource(7))
	for _, p := range pats {
		if _, ok := literalMatch(p, ""); !ok {
			t.Fatalf("%q not specialized", p)
		}
		re := regexp.MustCompile(p)
		for i := 0; i < 200000; i++ {
			n := rng.Intn(14)
			b := make([]byte, 0, n)
			for j := 0; j < n; j++ {
				b = append(b, alpha[rng.Intn(len(alpha))])
			}
			got, _ := literalMatch(p, string(b))
			if want := re.MatchString(string(b)); got != want {
				t.Fatalf("%q on %q: got %v want %v", p, b, got, want)
			}
		}
	}
	for _, p := range []string{`a.b`, `(^|/)a.`, `[`, ``, `^`, `(^|/)`, `a|b`, `a\.b`} {
		if _, ok := literalMatch(p, "x"); ok {
			t.Fatalf("%q must not be specialized", p)
		}
	}
}
