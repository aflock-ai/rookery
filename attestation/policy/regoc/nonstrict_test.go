// jade:ring local

package regoc

import (
	"context"
	"reflect"
	"testing"
)

// Options.Strict false: a builtin error makes the call undefined and nothing
// else, exactly as topdown without StrictBuiltinErrors. Strict true returns it.
func TestNonStrictBuiltinErrorIsUndefined(t *testing.T) {
	src := `package t.ns

deny[msg] {
	x := input.a / input.b
	msg := sprintf("div %v", [x])
}

deny[msg] {
	input.a == 7
	msg := "seven"
}
`
	mods := []Module{{Name: "ns.rego", Source: src}}
	eps := []Entrypoint{{Package: "t.ns", Rule: "deny"}}
	prog := mustCompile(t, mods, eps)
	for _, in := range []string{`{"a":1,"b":0}`, `{"a":7,"b":0}`, `{"a":6,"b":3}`, `{"a":"x","b":0}`} {
		input := decode(t, in)
		for _, strict := range []bool{false, true} {
			want, werr := topdownRefStrict(context.Background(), mods, eps, input, "p", strict)
			got, gerr := prog.Eval(context.Background(), MapInput(input), Options{PredicateType: "p", Strict: strict})
			if (werr == nil) != (gerr == nil) {
				t.Errorf("%s strict=%v: topdown err=%v compiled err=%v", in, strict, werr, gerr)
				continue
			}
			if werr == nil && !reflect.DeepEqual(want, got.Values) {
				t.Errorf("%s strict=%v: topdown %v compiled %v", in, strict, want, got.Values)
			}
			if !strict && gerr != nil {
				t.Errorf("%s: non-strict returned an error: %v", in, gerr)
			}
		}
	}
}

// A strict builtin error recorded before the rule turns out undefined wins over
// "undefined" (topdown query.go Iter), for complete rules and partial sets.
func TestStrictErrorBeatsUndefinedEntrypoint(t *testing.T) {
	src := `package t.su

deny = {"bad"} {
	input.a / input.b > 0
}
`
	mods := []Module{{Name: "su.rego", Source: src}}
	eps := []Entrypoint{{Package: "t.su", Rule: "deny"}}
	prog := mustCompile(t, mods, eps)
	for _, in := range []string{`{"a":1,"b":0}`, `{"a":1,"b":2}`, `{"a":-1,"b":2}`} {
		input := decode(t, in)
		for _, strict := range []bool{false, true} {
			want, werr := topdownRefStrict(context.Background(), mods, eps, input, "p", strict)
			got, gerr := prog.Eval(context.Background(), MapInput(input), Options{PredicateType: "p", Strict: strict})
			if (werr == nil) != (gerr == nil) {
				t.Errorf("%s strict=%v: topdown err=%v compiled err=%v", in, strict, werr, gerr)
				continue
			}
			if werr == nil && !reflect.DeepEqual(want, got.Values) {
				t.Errorf("%s strict=%v: topdown %v compiled %v", in, strict, want, got.Values)
			}
		}
	}
}

// Partial set whose only rule errors: the set is defined (empty) and the strict
// error still surfaces, matching topdown.
func TestStrictErrorPartialSetParity(t *testing.T) {
	src := "package t.sp\n\ndeny[m] {\n\tinput.a / input.b > 0\n\tm := \"bad\"\n}\n"
	mods := []Module{{Name: "sp.rego", Source: src}}
	eps := []Entrypoint{{Package: "t.sp", Rule: "deny"}}
	prog := mustCompile(t, mods, eps)
	for _, in := range []string{`{"a":1,"b":0}`, `{"a":1,"b":2}`} {
		input := decode(t, in)
		for _, strict := range []bool{false, true} {
			want, werr := topdownRefStrict(context.Background(), mods, eps, input, "p", strict)
			got, gerr := prog.Eval(context.Background(), MapInput(input), Options{PredicateType: "p", Strict: strict})
			if (werr == nil) != (gerr == nil) || (werr == nil && !reflect.DeepEqual(want, got.Values)) {
				t.Errorf("%s strict=%v: topdown %v/%v compiled %v/%v", in, strict, want, werr, got.Values, gerr)
			}
		}
	}
}
