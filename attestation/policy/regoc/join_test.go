// jade:ring local

package regoc

import (
	"context"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

const joinPkg = "t.join"

// The Adobe shape: a partial set joined with itself on one column.
const joinPolicy = `package t.join

src[x] { x := input.rows[_] }

deny[msg] {
	a := src[_]
	b := src[_]
	a[1] == b[1]
	a[2] < b[2]
	msg := sprintf("%v|%v", [a, b])
}
`

// Same join with the operands of == swapped and a different key column.
const joinPolicySwapped = `package t.join

src[x] { x := input.rows[_] }

deny[msg] {
	a := src[_]
	b := src[_]
	b[0] == a[0]
	a[2] != b[2]
	msg := sprintf("%v~%v", [a, b])
}
`

// Not the pattern (a statement between the scans and the equality): must
// take the nested loop and still agree.
const joinPolicyNotPattern = `package t.join

src[x] { x := input.rows[_] }

deny[msg] {
	a := src[_]
	b := src[_]
	count(a) > 0
	a[1] == b[1]
	a[2] < b[2]
	msg := sprintf("%v/%v", [a, b])
}
`

var joinAtoms = []string{
	`1`, `2`, `3`, `1`, `1.0`, `1e0`, `2.5`, `-0`, `0`, `9223372036854775807`, `9223372036854775808`,
	`"1"`, `"a"`, `"b"`, `""`, `true`, `false`, `null`, `[1]`, `[1,2]`, `{"k":1}`, `{}`, `[]`,
}

func randJoinInput(rng *rand.Rand, n int) string {
	var rows []string
	for i := 0; i < n; i++ {
		switch rng.Intn(12) {
		case 0:
			rows = append(rows, joinAtoms[rng.Intn(len(joinAtoms))]) // not an array
		case 1:
			rows = append(rows, fmt.Sprintf("[%s]", joinAtoms[rng.Intn(len(joinAtoms))])) // too short
		default:
			var cols [3]string
			for c := range cols {
				if rng.Intn(5) == 0 {
					cols[c] = joinAtoms[rng.Intn(len(joinAtoms))]
				} else {
					cols[c] = fmt.Sprint(rng.Intn(4))
				}
			}
			rows = append(rows, "["+strings.Join(cols[:], ",")+"]")
		}
	}
	return `{"rows":[` + strings.Join(rows, ",") + `]}`
}

func TestJoinMatchesTopdown(t *testing.T) {
	eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
	policies := map[string]string{"pattern": joinPolicy, "swapped": joinPolicySwapped, "notpattern": joinPolicyNotPattern}
	for name, src := range policies {
		mods := []Module{{Name: name + ".rego", Source: src}}
		prog := mustCompile(t, mods, eps)
		rng := rand.New(rand.NewSource(7))
		before := joinStats.narrowed.Load()
		beforeNested := joinStats.nested.Load()
		for i := 0; i < 600; i++ {
			n := rng.Intn(30)
			if i%100 == 99 {
				n = 0
			}
			checkParity(t, prog, parityCase{name: fmt.Sprintf("%s#%d", name, i), mods: mods, eps: eps, input: randJoinInput(rng, n)})
		}
		narrowed, nested := joinStats.narrowed.Load()-before, joinStats.nested.Load()-beforeNested
		t.Logf("%s: scans narrowed=%d nested=%d", name, narrowed, nested)
		switch name {
		case "notpattern":
			if narrowed != 0 {
				t.Errorf("notpattern was narrowed %d times; the shape must not match", narrowed)
			}
		default:
			if narrowed == 0 {
				t.Errorf("%s never took the narrowed path", name)
			}
			if nested == 0 {
				t.Errorf("%s never took the nested fallback (float, composite and bigint keys must)", name)
			}
		}
	}
}

// Integers only (the Maven case): every scan narrows, and the answer is
// the nested loop's, including duplicates of one key.
func TestJoinIntegerKeysAllNarrowed(t *testing.T) {
	eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
	mods := []Module{{Name: "j.rego", Source: joinPolicy}}
	prog := mustCompile(t, mods, eps)
	rng := rand.New(rand.NewSource(11))
	before, beforeNested := joinStats.narrowed.Load(), joinStats.nested.Load()
	for i := 0; i < 200; i++ {
		var rows []string
		for j := 0; j < rng.Intn(60); j++ {
			rows = append(rows, fmt.Sprintf("[%d,%d,%d]", rng.Intn(5), rng.Intn(8), rng.Intn(8)))
		}
		checkParity(t, prog, parityCase{name: fmt.Sprintf("ints#%d", i), mods: mods, eps: eps, input: `{"rows":[` + strings.Join(rows, ",") + `]}`})
	}
	if joinStats.nested.Load() != beforeNested {
		t.Errorf("integer keys fell back to the nested loop %d times", joinStats.nested.Load()-beforeNested)
	}
	if joinStats.narrowed.Load() == before {
		t.Error("integer keys never narrowed")
	}
}

// BenchmarkJoin measures the self-join at Maven-like sizes (distinct keys, no
// matches) with the join on and off. It is opt-in (go test -bench Join) because
// the nested loop is quadratic: at 100,000 rows it runs for minutes, which a
// local-ring test must not. TestJoinIntegerKeysAllNarrowed and the parity tests
// are the regression coverage. An evaluation error fails the benchmark.
func BenchmarkJoin(b *testing.B) {
	eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
	mods := []Module{{Name: "j.rego", Source: joinPolicy}}
	p := mustCompile(b, mods, eps)
	defer joinOff.Store(false)
	for _, n := range []int{1000, 10000, 100000} {
		var rows []string
		for i := 0; i < n; i++ {
			rows = append(rows, fmt.Sprintf("[%d,%d,%d]", i, i, i))
		}
		in := decode(b, `{"rows":[`+strings.Join(rows, ",")+`]}`)
		for _, mode := range []struct {
			name  string
			off   bool
			limit time.Duration
		}{{"join", false, 120 * time.Second}, {"nested", true, 60 * time.Second}} {
			if mode.off && n > 10000 {
				continue // the nested loop at 100,000 rows exceeds any sane bound
			}
			b.Run(fmt.Sprintf("rows=%d/%s", n, mode.name), func(b *testing.B) {
				joinOff.Store(mode.off)
				for i := 0; i < b.N; i++ {
					ctx, cancel := context.WithTimeout(context.Background(), mode.limit)
					_, err := p.Eval(ctx, MapInput(in), Options{Strict: true})
					cancel()
					if err != nil {
						b.Fatalf("rows=%d %s: %v", n, mode.name, err)
					}
				}
			})
		}
	}
}
