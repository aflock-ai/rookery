// jade:ring local

package regoc

import (
	"context"
	"encoding/json"
	"sort"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
)

// builtinCorpus gives, for every allowlisted builtin, a rule that makes the
// planner emit a call to it, and inputs that include wrong-typed operands.
// allowedBuiltins may only name builtins that appear here: a builtin enters
// the allowlist by a corpus case first (check.go).
var builtinCorpus = map[string]struct {
	body   string
	inputs []string
}{
	"equal":       {`deny[msg] { r := input.a == input.b; r; msg := "eq" }`, []string{`{"a":1,"b":1}`, `{"a":1,"b":"1"}`, `{"a":[1],"b":[1.0]}`}},
	"neq":         {`deny[msg] { input.a != input.b; msg := "ne" }`, []string{`{"a":1,"b":2}`, `{"a":{"x":1},"b":{"x":1}}`}},
	"lt":          {`deny[msg] { input.a < input.b; msg := "lt" }`, []string{`{"a":1,"b":2}`, `{"a":"a","b":"b"}`, `{"a":1,"b":"b"}`}},
	"lte":         {`deny[msg] { input.a <= input.b; msg := "le" }`, []string{`{"a":2,"b":2}`, `{"a":null,"b":false}`}},
	"gt":          {`deny[msg] { input.a > input.b; msg := "gt" }`, []string{`{"a":3,"b":2}`, `{"a":[2],"b":[1]}`}},
	"gte":         {`deny[msg] { input.a >= input.b; msg := "ge" }`, []string{`{"a":2,"b":2}`, `{"a":{},"b":[]}`}},
	"plus":        {`deny[msg] { x := input.a + input.b; msg := sprintf("%v", [x]) }`, []string{`{"a":1,"b":2}`, `{"a":0.1,"b":0.2}`, `{"a":"1","b":2}`}},
	"minus":       {`deny[msg] { x := input.a - input.b; msg := sprintf("%v", [x]) }`, []string{`{"a":1,"b":2}`, `{"a":1,"b":null}`}},
	"mul":         {`deny[msg] { x := input.a * input.b; msg := sprintf("%v", [x]) }`, []string{`{"a":3,"b":2.5}`, `{"a":1e200,"b":1e200}`}},
	"div":         {`deny[msg] { x := input.a / input.b; msg := sprintf("%v", [x]) }`, []string{`{"a":1,"b":3}`, `{"a":1,"b":0}`}},
	"rem":         {`deny[msg] { x := input.a % input.b; msg := sprintf("%v", [x]) }`, []string{`{"a":7,"b":3}`, `{"a":7,"b":0}`, `{"a":7.5,"b":2}`}},
	"abs":         {`deny[msg] { msg := sprintf("%v", [abs(input.a)]) }`, []string{`{"a":-3}`, `{"a":"x"}`}},
	"floor":       {`deny[msg] { msg := sprintf("%v", [floor(input.a)]) }`, []string{`{"a":-3.5}`, `{"a":2}`, `{"a":null}`}},
	"ceil":        {`deny[msg] { msg := sprintf("%v", [ceil(input.a)]) }`, []string{`{"a":-3.5}`, `{"a":2.0001}`}},
	"round":       {`deny[msg] { msg := sprintf("%v", [round(input.a)]) }`, []string{`{"a":2.5}`, `{"a":-0.5}`}},
	"count":       {`deny[msg] { msg := sprintf("%v", [count(input.a)]) }`, []string{`{"a":[1,2]}`, `{"a":"héé"}`, `{"a":{"k":1}}`, `{"a":7}`}},
	"sum":         {`deny[msg] { msg := sprintf("%v", [sum(input.a)]) }`, []string{`{"a":[1,2.5]}`, `{"a":["x"]}`, `{"a":{"1":1}}`}},
	"max":         {`deny[msg] { msg := sprintf("%v", [max(input.a)]) }`, []string{`{"a":[1,3,2]}`, `{"a":[]}`, `{"a":["b","a"]}`}},
	"min":         {`deny[msg] { msg := sprintf("%v", [min(input.a)]) }`, []string{`{"a":[1,3,2]}`, `{"a":[1,"a"]}`}},
	"sort":        {`deny[msg] { msg := sprintf("%v", [sort(input.a)]) }`, []string{`{"a":[3,1,"a",null,[1]]}`, `{"a":5}`}},
	"concat":      {`deny[msg] { msg := concat(",", input.a) }`, []string{`{"a":["x","y"]}`, `{"a":[1]}`, `{"a":[]}`}},
	"sprintf":     {`deny[msg] { msg := sprintf("%v %s %d", [input.a, input.b, input.c]) }`, []string{`{"a":[1],"b":"s","c":3}`, `{"a":{"k":null},"b":5,"c":"x"}`}},
	"startswith":  {`deny[msg] { startswith(input.s, "ab"); msg := "sw" }`, []string{`{"s":"abc"}`, `{"s":1}`, `{"s":""}`}},
	"endswith":    {`deny[msg] { endswith(input.s, "bc"); msg := "ew" }`, []string{`{"s":"abc"}`, `{"s":null}`}},
	"contains":    {`deny[msg] { contains(input.s, "b"); msg := "ct" }`, []string{`{"s":"abc"}`, `{"s":["b"]}`}},
	"lower":       {`deny[msg] { msg := lower(input.s) }`, []string{`{"s":"AbÉ"}`, `{"s":1}`}},
	"upper":       {`deny[msg] { msg := upper(input.s) }`, []string{`{"s":"aBé"}`, `{"s":true}`}},
	"trim_space":  {`deny[msg] { msg := trim_space(input.s) }`, []string{`{"s":"  a b\t\n"}`, `{"s":3}`}},
	"split":       {`deny[msg] { msg := split(input.s, ",")[_] }`, []string{`{"s":"a,b,,c"}`, `{"s":""}`, `{"s":4}`}},
	"substring":   {`deny[msg] { msg := substring(input.s, input.i, input.n) }`, []string{`{"s":"héllo","i":1,"n":3}`, `{"s":"abc","i":5,"n":1}`, `{"s":"abc","i":-1,"n":1}`, `{"s":"abc","i":1,"n":-1}`, `{"s":"abc","i":"x","n":1}`}},
	"replace":     {`deny[msg] { msg := replace(input.s, "a", "[a]") }`, []string{`{"s":"banana"}`, `{"s":1}`}},
	"indexof":     {`deny[msg] { msg := sprintf("%v", [indexof(input.s, "n")]) }`, []string{`{"s":"banana"}`, `{"s":"xyz"}`, `{"s":9}`}},
	"trim_prefix": {`deny[msg] { msg := trim_prefix(input.s, "/") }`, []string{`{"s":"/a/b"}`, `{"s":"a"}`, `{"s":5}`}},
	"trim_suffix": {`deny[msg] { msg := trim_suffix(input.s, "/") }`, []string{`{"s":"/a/b/"}`, `{"s":[]}`}},
	"regex.match": {`deny[msg] { regex.match(input.p, input.s); msg := "m" }`, []string{`{"p":"^a.c$","s":"abc"}`, `{"p":"[","s":"x"}`, `{"p":"a","s":5}`}},
	"regex.find_all_string_submatch_n": {`deny[msg] { m := regex.find_all_string_submatch_n(input.p, input.s, input.n)[_]; msg := concat("|", m) }`,
		[]string{`{"p":"(a)(b)?","s":"ab a ab","n":-1}`, `{"p":"(a)","s":"aaa","n":2}`, `{"p":"(","s":"a","n":1}`, `{"p":"a","s":"a","n":"1"}`, `{"p":"a","s":null,"n":1}`}},
	"regex.find_n":   {`deny[msg] { msg := regex.find_n(input.p, input.s, 2)[_] }`, []string{`{"p":"[a-z]+","s":"ab cd ef"}`, `{"p":"+","s":"x"}`}},
	"regex.split":    {`deny[msg] { msg := regex.split(input.p, input.s)[_] }`, []string{`{"p":"[,;]","s":"a,b;c"}`, `{"p":"*","s":"x"}`}},
	"regex.replace":  {`deny[msg] { msg := regex.replace(input.s, input.p, "<$1>") }`, []string{`{"p":"(a)","s":"banana"}`, `{"p":"(","s":"x"}`}},
	"re_match":       {`deny[msg] { re_match("^x", input.s); msg := "m" }`, []string{`{"s":"xy"}`, `{"s":3}`}},
	"regex.is_valid": {`deny[msg] { regex.is_valid(input.p); msg := "valid" }`, []string{`{"p":"a+"}`, `{"p":"("}`, `{"p":1}`}},
	"object.get":     {`deny[msg] { msg := object.get(input.o, input.k, "d") }`, []string{`{"o":{"a":"x"},"k":"a"}`, `{"o":{"a":"x"},"k":"b"}`, `{"o":{"a":{"b":"y"}},"k":["a","b"]}`, `{"o":[1],"k":0}`, `{"o":5,"k":"a"}`}},
	"object.keys":    {`deny[msg] { msg := object.keys(input.o)[_] }`, []string{`{"o":{"b":1,"a":2}}`, `{"o":[1]}`}},
	"array.concat":   {`deny[msg] { msg := sprintf("%v", [array.concat(input.a, input.b)]) }`, []string{`{"a":[1],"b":[2]}`, `{"a":[1],"b":"x"}`}},
	"internal.member_2": {`import future.keywords.in
deny[msg] { input.x in input.c; msg := "in" }`, []string{`{"x":1,"c":[1,2]}`, `{"x":"a","c":{"a":1}}`, `{"x":1,"c":5}`, `{"x":[1],"c":[[1]]}`}},
	"internal.member_3": {`import future.keywords.in
deny[msg] { input.k, input.v in input.c; msg := "m3" }`, []string{`{"k":1,"v":2,"c":[1,2]}`, `{"k":"a","v":2,"c":{"a":2}}`, `{"k":0,"v":1,"c":[1,2]}`, `{"k":0,"v":1,"c":3}`}},
	"and":        {`deny[msg] { s := input.a & input.b; count(s) > 0; msg := "and" }`, []string{`{"a":[1],"b":[1]}`}},
	"or":         {`deny[msg] { s := {1} | {input.n}; count(s) > 1; msg := "or" }`, []string{`{"n":2}`, `{"n":1}`}},
	"is_string":  {`deny[msg] { is_string(input.x); msg := "s" }`, []string{`{"x":"a"}`, `{"x":1}`, `{}`}},
	"is_number":  {`deny[msg] { is_number(input.x); msg := "n" }`, []string{`{"x":"a"}`, `{"x":1}`}},
	"is_boolean": {`deny[msg] { is_boolean(input.x); msg := "b" }`, []string{`{"x":true}`, `{"x":1}`}},
	"is_null":    {`deny[msg] { is_null(input.x); msg := "z" }`, []string{`{"x":null}`, `{}`, `{"x":0}`}},
	"is_object":  {`deny[msg] { is_object(input.x); msg := "o" }`, []string{`{"x":{}}`, `{"x":[]}`}},
	"is_array":   {`deny[msg] { is_array(input.x); msg := "a" }`, []string{`{"x":[]}`, `{"x":{}}`}},
	"is_set":     {`deny[msg] { is_set({input.x}); msg := "set" }`, []string{`{"x":1}`}},
	"type_name":  {`deny[msg] { msg := type_name(input.x) }`, []string{`{"x":null}`, `{"x":[1]}`, `{"x":{}}`, `{"x":1.5}`, `{"x":"s"}`, `{"x":false}`}},
	"to_number":  {`deny[msg] { msg := sprintf("%v", [to_number(input.x)]) }`, []string{`{"x":"12"}`, `{"x":"1e3"}`, `{"x":"abc"}`, `{"x":true}`, `{"x":null}`, `{"x":"0x10"}`}},
}

func TestBuiltinCorpusParity(t *testing.T) {
	for name, c := range builtinCorpus {
		m := mod(c.body)
		p, err := Compile(context.Background(), m, tdeny, nil)
		if err != nil {
			t.Errorf("%s: compile: %v", name, err)
			continue
		}
		if !p.Supports() {
			t.Errorf("%s: unsupported: %s", name, p.Why())
			continue
		}
		found := false
		for _, b := range p.Builtins() {
			found = found || b == name
		}
		if !found {
			t.Errorf("%s: the corpus rule's plan calls %v, not %s", name, p.Builtins(), name)
		}
		for i, in := range c.inputs {
			checkParity(t, p, parityCase{name: name + "/" + string(rune('0'+i)), mods: m, eps: tdeny, input: in})
		}
	}
}

// Every allowlisted builtin has a corpus case, and every corpus case's plan
// really calls it. Without this the allowlist grows by reading the spec.
func TestAllowlistIsCovered(t *testing.T) {
	var missing []string
	for name := range allowedBuiltins {
		if _, ok := builtinCorpus[name]; !ok {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("allowlisted builtins with no corpus case: %v", missing)
	}
}

// materializeSpy fails the test if a type predicate reads the operand's contents.
type materializeSpy struct {
	Node
	t *testing.T
}

func (s materializeSpy) Materialize() any {
	s.t.Helper()
	s.t.Error("type predicate materialized its operand")
	return s.Node.Materialize()
}

func TestTypePredicatesDoNotMaterialize(t *testing.T) {
	r := &run{}
	for name, in := range map[string]any{
		"is_object": map[string]any{"a": 1}, "is_array": []any{1}, "is_string": "x",
		"is_number": json.Number("1"), "is_boolean": true, "is_null": nil,
	} {
		v, ok := r.fastBuiltin(name, []val{&nodeVal{materializeSpy{MapInput(in), t}}})
		if !ok || v != ast.Boolean(true) {
			t.Errorf("%s: fast path ok=%v v=%v", name, ok, v)
		}
	}
}
