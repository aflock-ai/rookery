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

const setPkg = "t.set"

// A set of triples read every way a policy reads one: membership, count, a scan
// with a filter, the set itself handed to a builtin, and a set of mixed values.
const setPolicy = `package t.set

src[[p, q, d]] { r := input.rows[_]; p := r[0]; q := r[1]; d := r[2] }

mixed[x] { x := input.rows[_][_] }

deny[msg] { t := src[_]; t[2] == 1; msg := sprintf("scan %v", [t]) }
deny[msg] { src[[1, 2, 3]]; msg := "member" }
deny[msg] { msg := sprintf("count %d %d", [count(src), count(mixed)]) }
deny[msg] { msg := sprintf("whole %v", [sort(src)]) }
deny[msg] { msg := sprintf("union %v", [mixed | {"extra"}]) }
deny[msg] { mixed[1.0]; msg := "float member" }
deny[msg] { x := mixed[_]; is_string(x); msg := sprintf("str %v", [x]) }
`

func setInput(rng *rand.Rand, n int) string {
	atoms := []string{`1`, `2`, `3`, `1.0`, `-0`, `0`, `"a"`, `"1"`, `true`, `null`, `[1]`, `{"k":1}`, `9223372036854775808`}
	rows := make([]string, n)
	for i := range rows {
		c := make([]string, 3)
		for j := range c {
			if rng.Intn(6) == 0 {
				c[j] = atoms[rng.Intn(len(atoms))]
			} else {
				c[j] = fmt.Sprint(rng.Intn(4))
			}
		}
		rows[i] = "[" + strings.Join(c, ",") + "]"
	}
	return `{"rows":[` + strings.Join(rows, ",") + `]}`
}

// The interpreter's mSet and a plain ast.Set must give the same answer to every
// way of reading a set, element spellings that defeat the key included.
func TestMSetPolicyMatchesTopdownAndPlainSet(t *testing.T) {
	eps := []Entrypoint{{Package: setPkg, Rule: "deny"}}
	mods := []Module{{Name: "s.rego", Source: setPolicy}}
	prog := mustCompile(t, mods, eps)
	rng := rand.New(rand.NewSource(3))
	for i := 0; i < 400; i++ {
		c := parityCase{name: fmt.Sprintf("set#%d", i), mods: mods, eps: eps, input: setInput(rng, rng.Intn(25))}
		checkParity(t, prog, c) // mSet vs topdown
		setOff.Store(true)
		checkParity(t, prog, c) // ast.Set vs topdown
		setOff.Store(false)
	}
}

// best is the fastest of three evaluations of the policy over rows, with the
// interpreter's sets built as mSet (off=false) or as ast.Set (off=true).
// setScanPolicy only scans the set, as build_trace's join does: a whole set
// handed to a builtin (sort, union, count) is converted to an ast.Set and pays
// its cost, which would hide what this test measures.
const setScanPolicy = `package t.set

src[[p, q, d]] { r := input.rows[_]; p := r[0]; q := r[1]; d := r[2] }

deny[msg] { t := src[_]; t[2] == 1; msg := sprintf("scan %v", [t]) }
`

func bestEval(t *testing.T, prog *Program, in Node, off bool) time.Duration {
	t.Helper()
	setOff.Store(off)
	defer setOff.Store(false)
	best := time.Duration(1 << 62)
	for i := 0; i < 3; i++ {
		t0 := time.Now()
		if _, err := prog.Eval(context.Background(), in, Options{PredicateType: "x", Strict: true}); err != nil {
			t.Fatal(err)
		}
		best = min(best, time.Since(t0))
	}
	return best
}

// build_trace's shape: [pid, path, digest] triples whose element-hash sums
// collide (every sum here is the same), so ast.Set probes a run per insert and
// is quadratic. The same evaluation with mSet and with ast.Set runs in this
// process back to back; the ratio, not a wall budget, is what is asserted, so a
// loaded worker slows both sides alike. It fails if MakeSetStmt builds ast.Set.
func TestMSetCollidingTriplesBeatPlainSet(t *testing.T) {
	const n = 4000
	rows := make([]string, n)
	for i := range rows {
		rows[i] = fmt.Sprintf("[%d,%d,0]", i, n-i)
	}
	eps := []Entrypoint{{Package: setPkg, Rule: "deny"}}
	prog := mustCompile(t, []Module{{Name: "s.rego", Source: setScanPolicy}}, eps)
	in := MapInput(decode(t, `{"rows":[`+strings.Join(rows, ",")+`]}`))
	fast, slow := bestEval(t, prog, in, false), bestEval(t, prog, in, true)
	t.Logf("n=%d mSet=%v ast.Set=%v ratio=%.0fx", n, fast, slow, float64(slow)/float64(fast))
	if slow < 10*fast {
		t.Fatalf("mSet %v is not 10x faster than ast.Set %v", fast, slow)
	}
}
