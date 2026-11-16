// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package policy

// Differential fuzzing of the compiled backend (workstream 3).
//
// GENERATED policies over GENERATED inputs are TWO-WAY: compiled vs OPA
// topdown, both through the EvalBackend seam (so the strict missing-field probe
// is part of the answer). The Lean oracle models only the verdict semantics of
// Rego and the nineteen seeded rules, so it cannot judge a generated policy;
// the three-way arm for the seeded rules lives in
// cilock/cli/formal_seeded_rules_compiled_test.go. Do not call this three-way.
//
// FORMAL_DIFF_COMPILED_N and FORMAL_DIFF_COMPILED_SEED change the case count
// and seed. A mismatch prints the policy and the input, ready to minimise and
// commit under regoc/testdata/regressions.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func regoGenEnvInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

// regoGen writes one random Rego v0 module. The grammar is typed on purpose
// so most bodies evaluate; an ill-typed argument is injected at a low rate so
// the strict-builtin-error path is exercised too.
type regoGen struct {
	r      *rand.Rand
	vars   map[string][]string // type -> variables in scope
	helper []string
	rules  []string // zero-argument boolean/value rules usable as conditions
	n      int
}

func (g *regoGen) pick(xs ...string) string { return xs[g.r.IntN(len(xs))] }
func (g *regoGen) chance(p float64) bool    { return g.r.Float64() < p }
func (g *regoGen) fresh() string            { g.n++; return fmt.Sprintf("v%d", g.n) }

func (g *regoGen) lit(t string) string {
	switch t {
	case "str":
		return strconv.Quote(g.pick("a", "b", "", "abc", "x-y", "Hello World", "0123", "/etc/x", "ERROR"))
	case "num":
		return g.pick("0", "1", "2", "3", "5", "-1", "2.5", "1000000", "0.1", "1e3", "100")
	case "bool":
		return g.pick("true", "false")
	}
	return "null"
}

// ill returns an argument of the wrong type now and then.
func (g *regoGen) ill(t string) (string, bool) {
	if !g.chance(0.03) {
		return "", false
	}
	// input.* has type any, so the static type check passes and the
	// type error happens at run time, where strict builtin errors apply.
	return g.pick("input.s", "input.n", "input.z", "input.a", "input.o", "input.b", "input.q"), true
}

func (g *regoGen) varOf(t string) (string, bool) {
	if vs := g.vars[t]; len(vs) > 0 && g.chance(0.6) {
		return vs[g.r.IntN(len(vs))], true
	}
	return "", false
}

func (g *regoGen) str(d int) string {
	if s, ok := g.ill("str"); ok {
		return s
	}
	if v, ok := g.varOf("str"); ok {
		return v
	}
	if d <= 0 {
		return g.pick("input.s", "input.t", g.lit("str"), `object.get(input.o, "k1", "dflt")`)
	}
	switch g.r.IntN(11) {
	case 0:
		return "input.s"
	case 1:
		return "input.t"
	case 2:
		return g.lit("str")
	case 3:
		return fmt.Sprintf(`object.get(input.o, %s, %s)`, g.pick(`"k1"`, `"k2"`, `"nope"`), g.str(d-1))
	case 4:
		return fmt.Sprintf(`sprintf(%s, [%s, %s])`, g.pick(`"%v-%v"`, `"<%v|%v>"`, `"%s/%v"`), g.str(d-1), g.num(d-1))
	case 5:
		return fmt.Sprintf(`concat(%s, [%s, %s])`, g.pick(`","`, `""`, `" "`), g.str(d-1), g.str(d-1))
	case 6:
		return fmt.Sprintf(`%s(%s)`, g.pick("lower", "upper", "trim_space"), g.str(d-1))
	case 7:
		return fmt.Sprintf(`substring(%s, %s, %s)`, g.str(d-1), g.pick("0", "1", "2"), g.pick("1", "3", "-1"))
	case 8:
		return fmt.Sprintf(`replace(%s, %s, %s)`, g.str(d-1), g.pick(`"a"`, `"x"`, `"-"`), g.pick(`"_"`, `""`))
	case 9:
		return fmt.Sprintf(`trim_prefix(%s, %s)`, g.str(d-1), g.pick(`"/"`, `"a"`))
	default:
		return g.pick("input.o.k1", "input.r[0].id", "input.z", "input.s")
	}
}

func (g *regoGen) num(d int) string {
	if s, ok := g.ill("num"); ok {
		return s
	}
	if v, ok := g.varOf("num"); ok {
		return v
	}
	if d <= 0 {
		return g.pick("input.n", "input.m", g.lit("num"))
	}
	switch g.r.IntN(12) {
	case 0:
		return "input.n"
	case 1:
		return "input.m"
	case 2:
		return g.lit("num")
	case 3:
		return fmt.Sprintf(`count(%s)`, g.coll(d-1))
	case 4:
		return fmt.Sprintf(`(%s + %s)`, g.num(d-1), g.num(d-1))
	case 5:
		return fmt.Sprintf(`(%s - %s)`, g.num(d-1), g.num(d-1))
	case 6:
		return fmt.Sprintf(`(%s * %s)`, g.num(d-1), g.num(d-1))
	case 7:
		return fmt.Sprintf(`(%s / %s)`, g.num(d-1), g.pick(g.num(d-1), "0", "2")) // division by zero on purpose
	case 8:
		return fmt.Sprintf(`%s(%s)`, g.pick("abs", "floor", "ceil", "round"), g.num(d-1))
	case 9:
		return fmt.Sprintf(`indexof(%s, %s)`, g.str(d-1), g.pick(`"a"`, `"-"`, `"x"`))
	case 10:
		return `sum(input.a)`
	default:
		return fmt.Sprintf(`(%s %% %s)`, g.num(d-1), g.pick("2", "3", "0"))
	}
}

func (g *regoGen) coll(d int) string {
	switch g.r.IntN(9) {
	case 0:
		return "input.a"
	case 1:
		return "input.r"
	case 2:
		return "input.o"
	case 3:
		return `[x | x := input.r[_].id]`
	case 4:
		return `{x | x := input.a[_]}`
	case 5:
		return `{k: v | v := input.o[k]}`
	case 6:
		return fmt.Sprintf(`array.concat(input.a, [%s])`, g.num(d-1))
	case 7:
		return `object.keys(input.o)`
	default:
		return "input.r[_].tags"
	}
}

func (g *regoGen) cond(d int) string {
	switch g.r.IntN(18) {
	case 0:
		return fmt.Sprintf(`%s == %s`, g.str(d), g.str(d))
	case 1:
		return fmt.Sprintf(`%s != %s`, g.str(d), g.str(d))
	case 2:
		return fmt.Sprintf(`%s %s %s`, g.num(d), g.pick("<", "<=", ">", ">=", "==", "!="), g.num(d))
	case 3:
		return fmt.Sprintf(`startswith(%s, %s)`, g.str(d), g.str(0))
	case 4:
		return fmt.Sprintf(`endswith(%s, %s)`, g.str(d), g.str(0))
	case 5:
		return fmt.Sprintf(`contains(%s, %s)`, g.str(d), g.str(0))
	case 6:
		return fmt.Sprintf(`regex.match(%s, %s)`, g.pick(`"^[a-z]+$"`, `"[0-9]{2}"`, `"x|y"`, `"("`), g.str(d))
	case 7:
		return fmt.Sprintf(`not %s`, g.cond(d-1))
	case 8:
		return fmt.Sprintf(`%s in %s`, g.pick(g.str(0), g.num(0)), g.coll(0))
	case 9:
		return fmt.Sprintf(`count(%s) %s %s`, g.coll(d), g.pick(">", "==", "<"), g.pick("0", "1", "2"))
	case 10:
		return g.pick("input.b", "not input.b", "input.b == false")
	case 11:
		return fmt.Sprintf(`%s(%s)`, g.pick("is_string", "is_number", "is_object", "is_array", "is_null", "is_boolean"), g.pick("input.s", "input.n", "input.o", "input.a", "input.z", "input.q", "input.r[0]"))
	case 12:
		return fmt.Sprintf(`regex.match(%s, input.s)`, g.pick(`"^a"`, `"b$"`))
	case 13:
		return `input.r[_].sev > 2`
	case 14:
		return fmt.Sprintf(`%s == %s`, g.pick("input.o", "input.a", "input.r[0]", "input.r"), g.pick("input.o", "input.a", "{}", "[]", "input.r[1]"))
	case 15:
		if len(g.rules) > 0 {
			return g.rules[g.r.IntN(len(g.rules))]
		}
		return `every x in input.a { x > 0 }`
	case 16:
		return g.pick(`every x in input.a { x > 0 }`, `some y in input.a; y > 1`, `every r in input.r { r.sev > 0 }`, `data.rookery.predicateType == "https://example.com/pt"`, `data.rookery.predicateType != "https://example.com/pt"`)
	default:
		if len(g.helper) > 0 {
			return fmt.Sprintf(`%s(%s)`, g.helper[g.r.IntN(len(g.helper))], g.str(0))
		}
		return `input.n > 0`
	}
}

func (g *regoGen) module(pkg string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "package %s\n\nimport future.keywords.in\nimport future.keywords.every\n\n", pkg)
	if g.chance(0.3) {
		fmt.Fprintf(&b, "names[n] { n := input.r[_].id }\n")
		g.rules = append(g.rules, `count(names) > 1`, `names["a"]`, `not names["b"]`)
	}
	if g.chance(0.3) {
		fmt.Fprintf(&b, "lvl = \"hi\" { input.n > 5 } else = \"mid\" { input.n > 2 } else = \"lo\"\n")
		g.rules = append(g.rules, `lvl == "hi"`, `lvl != "lo"`)
	}
	if g.chance(0.3) {
		fmt.Fprintf(&b, "default flag = false\nflag { input.b }\nflag { count(input.a) > 2 }\n")
		g.rules = append(g.rules, `flag`, `not flag`)
	}
	hasLimit, hasDescribe := g.chance(0.5), g.chance(0.4)
	if hasLimit {
		fmt.Fprintf(&b, "limit := %s\n", g.lit("num"))
	}
	if g.chance(0.4) {
		fmt.Fprintf(&b, "tags := {t | t := input.r[_].tags[_]}\n")
	}
	for i, nh := 0, g.r.IntN(3); i < nh; i++ {
		name := fmt.Sprintf("h%d", i)
		fmt.Fprintf(&b, "%s(x) { %s }\n", name, strings.ReplaceAll(g.cond(1), "input.s", "x"))
		if g.chance(0.4) {
			fmt.Fprintf(&b, "%s(x) { %s }\n", name, strings.ReplaceAll(g.cond(1), "input.t", "x"))
		}
		g.helper = append(g.helper, name)
	}
	if hasDescribe {
		fmt.Fprintf(&b, "describe(x) = y { y := sprintf(\"got %%v\", [x]) }\n")
		fmt.Fprintf(&b, "describe(x) = \"nothing\" { not x }\n")
	}
	for i, nr := 0, 1+g.r.IntN(4); i < nr; i++ {
		g.vars = map[string][]string{}
		if hasLimit && g.chance(0.5) {
			g.vars["num"] = append(g.vars["num"], "limit")
		}
		fmt.Fprintf(&b, "deny[msg] {\n")
		if g.chance(0.4) {
			v := g.fresh()
			fmt.Fprintf(&b, "\t%s := input.r[_]\n", v)
			fmt.Fprintf(&b, "\t%s.sev %s %s\n", v, g.pick(">", "<", ">="), g.pick("1", "2", "3"))
			g.vars["str"] = append(g.vars["str"], v+".id")
		}
		if g.chance(0.25) {
			v := g.fresh()
			fmt.Fprintf(&b, "\t%s := input.a[_]\n\t%s %s %s\n", v, v, g.pick(">", "<", "!="), g.pick("0", "1", "2"))
			g.vars["num"] = append(g.vars["num"], v)
		}
		if g.chance(0.05) {
			v := g.fresh()
			fmt.Fprintf(&b, "\tsome %s\n\tinput.a[%s] %s %s\n", v, v, g.pick(">", "<", "=="), g.num(0))
			g.vars["num"] = append(g.vars["num"], v)
		}
		for c, nc := 0, g.r.IntN(4); c < nc; c++ {
			fmt.Fprintf(&b, "\t%s\n", g.cond(2))
		}
		if g.chance(0.3) {
			v := g.fresh()
			fmt.Fprintf(&b, "\t%s := %s\n\t%s != %s\n", v, g.str(2), v, g.lit("str"))
			g.vars["str"] = append(g.vars["str"], v)
		}
		if hasDescribe && g.chance(0.3) {
			fmt.Fprintf(&b, "\tmsg := describe(%s)\n}\n", g.str(1))
		} else {
			fmt.Fprintf(&b, "\tmsg := sprintf(%s, [%s, %s])\n}\n", g.pick(`"deny %v %v"`, `"rule%v: %v"`, `"%v/%v"`), g.str(1), g.num(1))
		}
	}
	return b.String()
}

// regoGenInput builds one random input document from the fixed schema, then
// perturbs it: deleted fields, wrong-typed fields, boundary numbers.
func regoGenInput(r *rand.Rand) string {
	pick := func(xs ...string) string { return xs[r.IntN(len(xs))] }
	num := func() string {
		return pick("0", "1", "2", "3", "5", "-1", "2.5", "1000000", "0.1", "1e3", "100", "1.0", "-0", "12345678901234567890", "1e-7", "3.14159")
	}
	str := func() string {
		return strconv.Quote(pick("a", "b", "", "abc", "x-y", "Hello World", "0123", "/etc/x", "ERROR", "xx", "ab12", "a b", " pad "))
	}
	arrN := func() string {
		var xs []string
		for i := 0; i < r.IntN(4); i++ {
			xs = append(xs, num())
		}
		return "[" + strings.Join(xs, ",") + "]"
	}
	recs := func() string {
		var xs []string
		for i := 0; i < r.IntN(4); i++ {
			tags := []string{}
			for j := 0; j < r.IntN(3); j++ {
				tags = append(tags, str())
			}
			xs = append(xs, fmt.Sprintf(`{"id":%s,"sev":%s,"tags":[%s]}`, str(), num(), strings.Join(tags, ",")))
		}
		return "[" + strings.Join(xs, ",") + "]"
	}
	fields := map[string]string{
		"s": str(), "t": str(), "n": num(), "m": num(), "b": pick("true", "false"),
		"a": arrN(), "r": recs(), "z": "null",
		"o": fmt.Sprintf(`{"k1":%s,"k2":%s}`, str(), num()),
	}
	wrong := []string{"null", "true", `"zz"`, "7", "[]", "{}", `[1,"a"]`, `{"k1":1}`}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		switch {
		case r.Float64() < 0.07:
			continue
		case r.Float64() < 0.07:
			parts = append(parts, fmt.Sprintf("%q:%s", k, wrong[r.IntN(len(wrong))]))
		default:
			parts = append(parts, fmt.Sprintf("%q:%s", k, fields[k]))
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func regoGenDecode(t testing.TB, js string) any {
	d := json.NewDecoder(bytes.NewReader([]byte(js)))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatalf("bad generated input %s: %v", js, err)
	}
	return v
}

// diffCompiled runs one set/input through topdown and the compiled backend
// and returns "" when they agree, else a description. routed reports that the
// compiled backend declined (Supports false or ErrUnsupportedAtRuntime).
func diffCompiled(ctx context.Context, td, cb EvalBackend, set PolicySet, input any) (mismatch string, routed bool, admitted bool, fellBack bool) {
	if !cb.Supports(set) {
		return "", true, false, false
	}
	req := EvalRequest{Set: set, AttestorType: "gen", PredicateType: "https://example.com/pt", Input: NewMapInput(input, nil)}
	tres, terr := td.Eval(ctx, req)
	cres, cerr := cb.Eval(ctx, req)
	if cerr != nil && strings.Contains(cerr.Error(), ErrUnsupportedAtRuntime.Error()) {
		return "", false, false, true
	}
	return compareResults(tres, terr, cres, cerr), false, terr == nil && tres.Err("gen") == nil, false
}

func TestFormalDifferentialCompiledGenerated(t *testing.T) {
	seed := uint64(regoGenEnvInt("FORMAL_DIFF_COMPILED_SEED", 20261113))
	n := regoGenEnvInt("FORMAL_DIFF_COMPILED_N", 600)
	r := rand.New(rand.NewPCG(seed, seed^0xc0de))
	td, cb := sharedBackend{NewTopdownBackend()}, sharedBackend{NewCompiledBackend(32)}
	ctx := context.Background()
	var routed, admitted, ran, bad, fellBack int
	why := map[string]int{}
	for i := 0; i < n; i++ {
		g := &regoGen{r: r, vars: map[string][]string{}}
		src := g.module("gen.p")
		pols := []RegoPolicy{{Name: "gen.rego", Module: []byte(src)}}
		if r.IntN(4) == 0 {
			g2 := &regoGen{r: r, vars: map[string][]string{}}
			src2 := g2.module("gen.q")
			pols = append(pols, RegoPolicy{Name: "gen2.rego", Module: []byte(src2)})
			src += "\n// ---- second module (gen.q) ----\n" + src2
		}
		set := NewPolicySet(pols)
		for k := 0; k < 6; k++ {
			in := regoGenInput(r)
			mm, rt, adm, fb := diffCompiled(ctx, td, cb, set, regoGenDecode(t, in))
			if fb {
				fellBack++
				continue
			}
			if rt {
				routed++
				why[cb.EvalBackend.(*compiledBackend).programs(ctx, set).whyNot]++
				break
			}
			ran++
			if adm {
				admitted++
			}
			if mm != "" {
				bad++
				if bad <= 5 {
					t.Errorf("MISMATCH (seed %d case %d): %s\n--- policy\n%s\n--- input\n%s", seed, i, mm, src, in)
				}
			}
		}
	}
	t.Logf("two-way (topdown vs compiled), generated policies: %d policies, %d evaluations, %d admitted, %d evaluations fell back to topdown at run time (builtin error), %d policies routed to topdown statically, mismatches=%d (seed %d)", n, ran, admitted, fellBack, routed, bad, seed)
	for w, c := range why {
		t.Logf("routed %d: %s", c, w)
	}
	if bad > 0 {
		t.Fatalf("%d mismatches", bad)
	}
}

// sharedBackend runs a backend the way the Router does for one backend: its
// answer, then the checks every backend is subject to. Unlike a one-backend
// Router it passes ErrUnsupportedAtRuntime through, which the harness counts.
type sharedBackend struct{ EvalBackend }

func (s sharedBackend) Eval(ctx context.Context, req EvalRequest) (EvalResult, error) {
	return EvalChecked(ctx, s.EvalBackend, req)
}
