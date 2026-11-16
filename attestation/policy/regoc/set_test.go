// jade:ring local

package regoc

import (
	"fmt"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
)

// mSet against ast.Set: same size, same membership, same iteration order, for
// every value shape, with the odd spellings that must hand the set back to OPA.
func TestMSetMatchesASTSet(t *testing.T) {
	vals := []string{`1`, `1.0`, `-0`, `0`, `"a"`, `"1"`, `true`, `null`, `[1,2,3]`, `[3,2,1]`, `[1.0,2,3]`, `[[1],[2]]`, `{"k":1}`, `[]`, `{}`,
		`9007199254740993`, `9007199254740992`, `1e2`, `100`, `"é"`, `[1,"a",null,true]`}
	terms := make([]*ast.Term, len(vals))
	for i, s := range vals {
		terms[i] = ast.MustParseTerm(s)
	}
	for seed := 0; seed < 400; seed++ {
		ms, os := newMSet(), ast.NewSet()
		for k := 0; k < 12; k++ {
			x := terms[(seed*7+k*13+k*k)%len(terms)]
			ms.add(x)
			os.Add(x)
		}
		var a, b []string
		_ = ms.Iter(func(x *ast.Term) error { a = append(a, x.String()); return nil })
		_ = os.Iter(func(x *ast.Term) error { b = append(b, x.String()); return nil })
		if ms.Len() != os.Len() || strings.Join(a, "|") != strings.Join(b, "|") {
			t.Fatalf("seed %d: mSet %v, ast.Set %v", seed, a, b)
		}
		for _, p := range terms {
			if ms.contains(p.Value) != os.Contains(p) {
				t.Fatalf("seed %d: contains %v differs", seed, p)
			}
		}
	}
}

// The collision shape: sums of [pid, path, digest] repeat, so ast.Set walks a
// run per insert. mSet must not.
func TestMSetCollidingTriples(t *testing.T) {
	const n = 30000
	ms := newMSet()
	for i := 0; i < n; i++ {
		ms.add(ast.MustParseTerm(fmt.Sprintf("[%d,%d,%d]", 1000+i, 5000-i%50, i%7)))
	}
	if ms.Len() != n || ms.fb != nil {
		t.Fatalf("len=%d fell back=%v", ms.Len(), ms.fb != nil)
	}
}

// Only values the key vouches for: the set must stay an mSet (no fallback) and
// still agree with ast.Set on size, order and membership. The mixed-value test
// above falls back almost every time, so it cannot see a wrong key.
func TestMSetKeyableValuesStayKeyedAndAgree(t *testing.T) {
	pool := []string{`0`, `1`, `2`, `-0`, `100`, `9007199254740993`, `"a"`, `"1"`, `"s1:a"`, `true`, `false`, `null`,
		`[1,2,3]`, `[3,2,1]`, `[1,23]`, `[12,3]`, `[[1],[2]]`, `[[1,2]]`, `[]`, `["1"]`, `[1]`, `[true]`}
	terms := make([]*ast.Term, len(pool))
	for i, s := range pool {
		terms[i] = ast.MustParseTerm(s)
	}
	for seed := 0; seed < 300; seed++ {
		ms, os := newMSet(), ast.NewSet()
		for k := 0; k < 15; k++ {
			x := terms[(seed*11+k*7+k*k*3)%len(terms)]
			ms.add(x)
			os.Add(x)
		}
		if ms.fb != nil {
			t.Fatalf("seed %d: fell back on keyable values", seed)
		}
		var a, b []string
		_ = ms.Iter(func(x *ast.Term) error { a = append(a, x.String()); return nil })
		_ = os.Iter(func(x *ast.Term) error { b = append(b, x.String()); return nil })
		if ms.Len() != os.Len() || strings.Join(a, "|") != strings.Join(b, "|") {
			t.Fatalf("seed %d: mSet %v, ast.Set %v", seed, a, b)
		}
		for _, p := range terms {
			if ms.contains(p.Value) != os.Contains(p) {
				t.Fatalf("seed %d: contains %v differs", seed, p)
			}
		}
	}
}
