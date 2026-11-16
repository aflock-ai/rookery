// jade:ring local

package regoc

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

const litPkg = "t.lit"

// Literal patterns the matcher takes, patterns it must leave to OPA, a
// non-string operand and a pattern that is not a constant (including one RE2
// rejects): the interpreter must give topdown's values and topdown's error.
const litPolicy = `package t.lit

deny[msg] { p := input.paths[_]; regex.match("(^|/)src/", p); msg := sprintf("comp %v", [p]) }
deny[msg] { p := input.paths[_]; regex.match("^/usr/", p); msg := sprintf("prefix %v", [p]) }
deny[msg] { p := input.paths[_]; regex.match("class", p); msg := sprintf("sub %v", [p]) }
deny[msg] { p := input.paths[_]; regex.match("a.c", p); msg := sprintf("dot %v", [p]) }
deny[msg] { p := input.paths[_]; regex.match("(^|/)a-b_c/", p); msg := sprintf("dash %v", [p]) }
deny[msg] { regex.match("(^|/)src/", input.num); msg := "num" }
deny[msg] { regex.match(input.pat, input.s); msg := "dynamic" }
`

// litInput draws an input. fails counts the rules the input makes raise a
// strict builtin error: the non-string operand and the pattern RE2 rejects.
func litInput(rng *rand.Rand) (js string, fails int) {
	alpha := []string{"src/", "/", "a", "b", "c", "-", "_", "x", ".", "class", "usr/", "é", "src", "a-b_c/"}
	paths := make([]string, rng.Intn(8))
	for i := range paths {
		s := ""
		for k := rng.Intn(5); k >= 0; k-- {
			s += alpha[rng.Intn(len(alpha))]
		}
		paths[i] = s
	}
	in := map[string]any{"paths": paths, "s": "src/a", "pat": []string{"src/", "^s"}[rng.Intn(2)], "num": "src/x"}
	if rng.Intn(3) == 0 {
		in["num"] = json.Number("7")
		fails++
	}
	if rng.Intn(3) == 0 {
		in["pat"] = []string{"(", "[a-"}[rng.Intn(2)]
		fails++
	}
	b, _ := json.Marshal(in)
	return string(b), fails
}

// outcomeParity is checkParity without the error text: both engines error or
// both do not, and when neither does the values are equal. With two failing
// rules in one input topdown and the interpreter can reach different ones
// first (the known error-ordering divergence), so only the outcome is compared.
func outcomeParity(t *testing.T, prog *Program, c parityCase) {
	t.Helper()
	want, werr := topdownRef(context.Background(), c.mods, c.eps, decode(t, c.input), "https://example.com/pt")
	got, gerr := prog.Eval(context.Background(), MapInput(decode(t, c.input)), Options{PredicateType: "https://example.com/pt", Strict: true})
	switch {
	case (werr == nil) != (gerr == nil):
		t.Errorf("%s: topdown err=%v compiled err=%v", c.name, werr, gerr)
	case werr == nil && !reflect.DeepEqual(want, got.Values):
		t.Errorf("%s: values differ\n topdown:  %#v\n compiled: %#v", c.name, want, got.Values)
	}
}

func TestLiteralRegexPolicyMatchesTopdown(t *testing.T) {
	eps := []Entrypoint{{Package: litPkg, Rule: "deny"}}
	mods := []Module{{Name: "l.rego", Source: litPolicy}}
	prog := mustCompile(t, mods, eps)
	rng := rand.New(rand.NewSource(9))
	before := litHits.Load()
	multi := 0
	for i := 0; i < 500; i++ {
		in, fails := litInput(rng)
		c := parityCase{name: fmt.Sprintf("lit#%d", i), mods: mods, eps: eps, input: in}
		check := checkParity // exact: values and error text
		if fails > 1 {
			check, multi = outcomeParity, multi+1
		}
		check(t, prog, c)
		litOff.Store(true)
		hits := litHits.Load()
		check(t, prog, c)
		litOff.Store(false)
		if litHits.Load() != hits {
			t.Fatal("litOff did not turn the specialization off")
		}
	}
	if litHits.Load() == before {
		t.Fatal("the literal matcher never answered a call")
	}
	if multi == 0 {
		t.Fatal("no input had two failing rules")
	}
}

// The pattern of regex.match can come from the input. Nothing may be retained
// per pattern: 40000 distinct 1 KB patterns (valid and invalid) leave the heap
// where it was, and the shape test allocates nothing.
func TestLiteralMatchRetainsNothingPerPattern(t *testing.T) {
	for pat, max := range map[string]float64{"src/": 0, "^src/": 0, "(^|/)src/": 1} {
		if n := testing.AllocsPerRun(100, func() { literalMatch(pat, "/w/src/A.java") }); n > max {
			t.Errorf("literalMatch(%q) allocates %v times, want at most %v", pat, n, max)
		}
	}
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	pad := strings.Repeat("a", 1000)
	for i := 0; i < 40000; i++ {
		p := fmt.Sprintf("%s%d", pad, i)
		if i%2 == 0 {
			p = "(^|/)" + p
		}
		literalMatch(p, "x")
		literalMatch(p+"(", "x")
	}
	if grew := int64(heap()) - int64(before); grew > 8<<20 {
		t.Errorf("heap grew %d bytes over 40000 distinct patterns", grew)
	}
}

// Both operands of regex.match can come from the input, and RE2 rejects
// "(^|/)aaa...a" over a slash-free "baaa...a" in linear time. The matcher must
// not turn that into quadratic work. The same adversarial input goes through
// the matcher, through Go's regexp (RE2) for the answer, and through
// strings.Contains(s, "/"+l), the linear reference the matcher is defined by.
// The matcher must agree with RE2 and take at most 5x the reference's time
// (best of three each); a quadratic scan is orders of magnitude slower at this
// size, so the bound has huge headroom either way.
func TestLiteralMatchOverlappingLiteralsStayLinear(t *testing.T) {
	const m, n = 1000, 200000
	l := strings.Repeat("a", m)
	pat, s := "(^|/)"+l, "b"+strings.Repeat("a", n)
	best := func(f func() bool) (bool, time.Duration) {
		var got bool
		d := time.Duration(1 << 62)
		for i := 0; i < 3; i++ {
			t0 := time.Now()
			got = f()
			d = min(d, time.Since(t0))
		}
		return got, d
	}
	re := regexp.MustCompile(pat)
	want, reT := best(func() bool { return re.MatchString(s) })
	ref, refT := best(func() bool { return strings.HasPrefix(s, l) || strings.Contains(s, "/"+l) })
	got, litT := best(func() bool { m, _ := literalMatch(pat, s); return m })
	t.Logf("m=%d n=%d: literalMatch %v, reference %v, RE2 %v", m, n, litT, refT, reT)
	if got != want || ref != want {
		t.Fatalf("literalMatch=%v reference=%v RE2=%v", got, ref, want)
	}
	if litT > 5*refT+time.Millisecond {
		t.Errorf("literalMatch took %v, the linear reference %v", litT, refT)
	}
}
