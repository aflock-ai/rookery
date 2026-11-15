// jade:ring local

package regoc

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func mod(body string) []Module {
	return []Module{{Name: "t.rego", Source: "package t\n\n" + body}}
}

var tdeny = []Entrypoint{{Package: "t", Rule: "deny"}}

// errorParity compiles body and checks compiled == topdown (values or error
// text) on each input. These policies are small enough that topdown's rule
// index prunes nothing, so builtin-error parity is exact.
func errorParity(t *testing.T, name, body string, inputs ...string) {
	t.Helper()
	m := mod(body)
	p := mustCompile(t, m, tdeny)
	for i, in := range inputs {
		checkParity(t, p, parityCase{name: fmt.Sprintf("%s/%d", name, i), mods: m, eps: tdeny, input: in})
	}
}

func TestStrictBuiltinErrorParity(t *testing.T) {
	// regex.find_all_string_submatch_n: type errors from the input.
	errorParity(t, "regex-find-all", `deny[msg] { m := regex.find_all_string_submatch_n("([0-9]+)", input.s, -1)[_]; msg := m[1] }`,
		`{"s":"a12 b34"}`, `{"s":5}`, `{"s":null}`, `{"s":["x"]}`, `{}`, `{"s":""}`)
	// the pattern comes from the input, so a bad pattern is a run-time error
	errorParity(t, "regex-bad-pattern", `deny[msg] { regex.match(input.p, "abc"); msg := "hit" }`,
		`{"p":"("}`, `{"p":"a"}`, `{"p":"abc"}`, `{"p":3}`, `{}`)
	// division by zero and mod by zero
	errorParity(t, "div-zero", `deny[msg] { x := input.a / input.b; x > 1; msg := sprintf("%v", [x]) }`,
		`{"a":4,"b":2}`, `{"a":4,"b":0}`, `{"a":"x","b":1}`, `{"a":0,"b":0}`)
	errorParity(t, "rem-zero", `deny[msg] { x := input.a % input.b; x == 0; msg := "z" }`,
		`{"a":4,"b":2}`, `{"a":4,"b":0}`, `{"a":1.5,"b":2}`)
	// type errors on non-objects
	errorParity(t, "object-get-nonobject", `deny[msg] { v := object.get(input.o, "k", "d"); v == "d"; msg := "dflt" }`,
		`{"o":{}}`, `{"o":[]}`, `{"o":"s"}`, `{"o":null}`, `{"o":1}`, `{}`)
	errorParity(t, "count-scalar", `deny[msg] { count(input.x) > 0; msg := "c" }`,
		`{"x":[1]}`, `{"x":"abc"}`, `{"x":5}`, `{"x":null}`, `{"x":{"a":1}}`)
	errorParity(t, "string-ops-wrong-type", `deny[msg] { startswith(input.s, "a"); upper(input.s) == "AB"; msg := "u" }`,
		`{"s":"ab"}`, `{"s":1}`, `{"s":true}`, `{"s":[]}`)
	// error inside negation and inside a comprehension are still errors
	errorParity(t, "error-in-negation", `deny[msg] { not startswith(input.s, "z"); msg := "no-z" }`,
		`{"s":"a"}`, `{"s":1}`, `{}`)
	errorParity(t, "error-in-comprehension", `deny[msg] { xs := [x | x := input.a[_]; x > 1]; count(xs) > 0; msg := "big" }`,
		`{"a":[1,2]}`, `{"a":["s",2]}`, `{"a":[null]}`, `{"a":5}`)
	// sprintf with an object, set and number
	errorParity(t, "sprintf-values", `deny[msg] { msg := sprintf("%v|%v|%v", [input.o, {1,2}, input.n]) }`,
		`{"o":{"b":1,"a":[1,2.50]},"n":1e3}`, `{"o":null,"n":0.1}`)
}

// Numbers: json.Number text must survive. 1e3 vs 1000 compare equal, and the
// message prints what OPA prints.
func TestNumberHandling(t *testing.T) {
	errorParity(t, "numbers", `deny[msg] { input.n == 1000; msg := sprintf("%v", [input.n]) }`,
		`{"n":1000}`, `{"n":1e3}`, `{"n":1000.0}`, `{"n":"1000"}`, `{"n":10000000000000000000000}`)
	errorParity(t, "float", `deny[msg] { x := input.n * 3; msg := sprintf("%v", [x]) }`,
		`{"n":0.1}`, `{"n":1e-7}`, `{"n":12345678901234567890}`, `{"n":-0}`)
	errorParity(t, "round", `deny[msg] { x := round(input.n); msg := sprintf("%v", [x]) }`,
		`{"n":2.5}`, `{"n":-2.5}`, `{"n":1e300}`)
}

// Undefined is not false. A rule body whose last expression is undefined must
// not fire; `not` over a missing field fires.
func TestUndefinedVersusFalse(t *testing.T) {
	errorParity(t, "undef-vs-false", `deny[msg] { input.b == false; msg := "is-false" }
deny[msg] { not input.b; msg := "not-b" }
deny[msg] { not input.c.d; msg := "no-c-d" }
deny[msg] { input.b != true; msg := "ne-true" }`,
		`{"b":false}`, `{"b":true}`, `{}`, `{"b":null}`, `{"b":0}`, `{"c":{"d":false}}`, `{"c":5}`)
}

// Set semantics: duplicates collapse, order is OPA's set order.
func TestDenySetOrder(t *testing.T) {
	errorParity(t, "set-order", `deny[msg] { x := input.a[_]; msg := sprintf("m-%v", [x]) }`,
		`{"a":[3,1,2,1,3]}`, `{"a":[10,9,100,"b","a"]}`, `{"a":[]}`)
	errorParity(t, "dup-msgs", `deny[msg] { input.a[_]; msg := "same" }`, `{"a":[1,2,3]}`)
}

// A hostile policy must hit the deadline checkpoint, not run to completion.
func TestDeadlineCheckpoint(t *testing.T) {
	m := mod(`deny[msg] { input.a[_] != 0; input.a[_] != 0; input.a[_] != 0; input.a[_] != 7; msg := "x" }`)
	p := mustCompile(t, m, tdeny)
	var xs []string
	for i := 0; i < 3000; i++ {
		xs = append(xs, "1")
	}
	in := decode(t, `{"a":[`+strings.Join(xs, ",")+`]}`)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := p.Eval(ctx, MapInput(in), Options{Strict: true})
	if err == nil {
		t.Fatal("hostile policy finished: it was supposed to be cut off")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("deadline honoured only after %v", time.Since(start))
	}
	if ctx.Err() == nil {
		t.Fatalf("error without cancelled context: %v", err)
	}
}

// Supports is conservative: with, unsafe, unlisted and non-deterministic
// builtins, dynamic refs all route to topdown.
func TestSupportsRejects(t *testing.T) {
	for name, body := range map[string]string{
		"with":          "f { input.x == 1 }\ndeny[msg] { f with input as {\"x\": 1}; msg := \"w\" }",
		"walk":          "deny[msg] { walk(input, [p, v]); v == 1; msg := \"w\" }",
		"time":          "deny[msg] { time.now_ns() > 0; msg := \"t\" }",
		"uuid":          "deny[msg] { uuid.rfc4122(\"k\") != \"\"; msg := \"u\" }",
		"unlisted":      "deny[msg] { json.marshal(input) != \"\"; msg := \"j\" }",
		"dynamic-data":  "deny[msg] { data.t[input.k]; msg := \"d\" }\nfoo := 1",
		"numbers.range": "deny[msg] { numbers.range(1, 3)[_] == 2; msg := \"r\" }",
		"object.union":  "deny[msg] { x := object.union(input.a, input.b); x.k == 1; msg := \"o\" }",
	} {
		p, err := Compile(context.Background(), mod(body), tdeny, nil)
		if err == nil && p.Supports() {
			t.Errorf("%s: Supports() = true; the static walk must reject it", name)
		}
	}
	// net.cidr_* are UnsafeBuiltins in rego.go: removed from capabilities, so
	// the policy does not compile and topdown reports its own compile error.
	if _, err := Compile(context.Background(), mod(`deny[msg] { net.cidr_contains("10.0.0.0/8", input.ip); msg := "n" }`), tdeny, nil); err == nil {
		t.Error("net.cidr_contains compiled under restricted capabilities")
	}
}

// Partial objects, functions with several clauses, else, default, comprehensions,
// some-in, every: constructs the seeded rules and Adobe's policy rely on.
func TestConstructParity(t *testing.T) {
	errorParity(t, "partial-object", "deny[msg] { msg := m[_] }\nm[k] = v { v := input.a[k] }", `{"a":{"x":"1","y":"2"}}`, `{"a":{}}`, `{"a":[5,6]}`, `{}`)
	errorParity(t, "else-default", "default lvl = \"low\"\nlvl = \"high\" { input.n > 5 } else = \"mid\" { input.n > 2 }\ndeny[msg] { msg := lvl }", `{"n":9}`, `{"n":3}`, `{"n":1}`, `{}`)
	errorParity(t, "multi-clause-fn", "g(x) = \"a\" { x == 1 }\ng(x) = \"b\" { x == 2 }\ndeny[msg] { msg := g(input.n) }", `{"n":1}`, `{"n":2}`, `{"n":3}`)
	errorParity(t, "fn-conflict", "g(x) = \"a\" { x > 0 }\ng(x) = \"b\" { x > 1 }\ndeny[msg] { msg := g(input.n) }", `{"n":1}`, `{"n":2}`)
	errorParity(t, "complete-conflict", "v = 1 { input.a }\nv = 2 { input.b }\ndeny[msg] { msg := sprintf(\"%v\", [v]) }", `{"a":true}`, `{"a":true,"b":true}`)
	errorParity(t, "set-comp", "deny[msg] { s := {x | x := input.a[_].k}; count(s) > 1; msg := concat(\",\", sort(s)) }", `{"a":[{"k":"b"},{"k":"a"},{"k":"b"}]}`, `{"a":[]}`)
	errorParity(t, "obj-comp", "deny[msg] { o := {k: v | v := input.a[k]}; o.x == 1; msg := \"x\" }", `{"a":{"x":1}}`, `{"a":{"x":2}}`)
	errorParity(t, "some-in", "import future.keywords.in\ndeny[msg] { some x in input.a; x > 2; msg := sprintf(\"%v\", [x]) }", `{"a":[1,3,5]}`, `{"a":{"k":9}}`, `{"a":[]}`)
	errorParity(t, "in-membership", "import future.keywords.in\ndeny[msg] { input.s in {\"a\", \"b\"}; msg := \"in\" }", `{"s":"a"}`, `{"s":"c"}`, `{}`)
	errorParity(t, "every", "import future.keywords.every\ndeny[msg] { every x in input.a { x > 0 }; msg := \"all-pos\" }", `{"a":[1,2]}`, `{"a":[1,-2]}`, `{"a":[]}`, `{"a":["s"]}`)
	errorParity(t, "nested-iter", "deny[msg] { r := input.r[_]; t := r.tags[_]; t == \"p\"; msg := r.id }", `{"r":[{"id":"1","tags":["p","q"]},{"id":"2","tags":["q"]},{"id":"3"}]}`)
	errorParity(t, "pred-type", "deny[msg] { msg := data.rookery.predicateType }", `{}`)
	errorParity(t, "pred-type-neq", "deny[msg] { data.rookery.predicateType == \"https://example.com/pt\"; msg := \"pt\" }", `{}`)
	errorParity(t, "missing-data", "deny[msg] { data.other.x == 1; msg := \"o\" }", `{}`)
	errorParity(t, "array-index", "deny[msg] { input.a[1] == \"b\"; msg := \"idx\" }", `{"a":["a","b"]}`, `{"a":["a"]}`, `{"a":{"1":"b"}}`)
	errorParity(t, "unicode-keys", "deny[msg] { input[\"héllo\"] == 1; msg := \"u\" }", `{"héllo":1}`, `{"hello":1}`)
	errorParity(t, "eq-composites", "deny[msg] { input.a == input.b; msg := \"eq\" }", `{"a":{"x":[1,2]},"b":{"x":[1,2.0]}}`, `{"a":[1],"b":[1,2]}`, `{"a":{},"b":[]}`)
}
