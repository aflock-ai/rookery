// jade:ring local

package regoc

import "testing"

// Regression cases from differential runs. Each one was a real mismatch.

// 2026-11-13, found by the seeded-rule three-way run (trace-exec): a builtin
// error recorded earlier must replace the conflict error that ended the run
// (topdown query.go: under StrictBuiltinErrors errs[0] overrides err).
func TestRegressionStrictErrorOverridesConflict(t *testing.T) {
	errorParity(t, "strict-overrides-conflict", `deny[msg] { p := input.p[_]; not ok(p); msg := d(p) }
ok(p) { startswith(p.x, "/") }
d(p) = x { x := p.v }
d(p) = "none" { not p.v }`, `{"p":[{"x":5,"v":false}]}`, `{"p":[{"x":"/a","v":false}]}`, `{"p":[{"x":"a","v":false}]}`)
}

// 2026-11-13, found by the generated two-way run: topdown's rule index drops a
// rule whose indexed input ref (input.t) is undefined before any body
// expression runs, so the object.get type error earlier in that body is never
// recorded. The plan has no index and does run it. regoc itself reports that
// error (so this is a documented divergence of the interpreter); the verifier
// backend hands every interpreter error to topdown (evalbackend_compiled.go
// mapErr), and policy.TestRegressionIndexPrunedBodyHidesBuiltinError holds the
// backend to topdown's answer.
func TestInterpreterSeesErrorTopdownIndexHides(t *testing.T) {
	m := mod(`deny[msg] { y := object.get(input.o, "k2", "0123"); x := input.t; msg := "m" }`)
	p := mustCompile(t, m, tdeny)
	in := decode(t, `{"o":null}`)
	_, werr := topdownRef(t.Context(), m, tdeny, in, "x")
	_, gerr := p.Eval(t.Context(), MapInput(in), Options{Strict: true})
	if werr != nil {
		t.Fatalf("topdown now reports the error too (%v): the index premise changed, revisit mapErr", werr)
	}
	if gerr == nil {
		t.Fatal("interpreter no longer reports the error topdown's index hides")
	}
}
