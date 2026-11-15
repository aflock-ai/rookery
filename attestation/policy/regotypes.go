// Copyright 2026 TestifySec, Inc.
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

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
	"github.com/open-policy-agent/opa/types"
)

// Rego orders values of different types by type (null < boolean < number <
// string < array < object < set) instead of failing, so an ordering
// comparison never errors on a value of the wrong type: `input.critical > 0`
// is false for `critical: null` or `false`, and `input.approvals < 2` is
// false for `approvals: "1"`. The deny does not fire and the engine admits.
//
// Under HardeningOptions.EnforceRegoComparableTypes an admit is checked for
// that at evaluation time, not by reading the policy's syntax. Every ordering
// comparison Rego evaluates, whatever spelled it (`a < b`, `lt(a, b, out)`,
// one nested in another term, in a comprehension, an `every`, a `some ... in`
// domain, a helper, a function, an `else`, under `with`, through an import
// alias), is a call of the lt, lte, gt or gte builtin. The check evaluates the
// deny rules again with those calls pointed at checked twins that see both
// operands' values, record a pair of different types with the call's source
// location and text, and return the real comparison's result, so the
// evaluation takes the same path it took to admit. A recorded pair refuses
// the admit. Coercing (to_number(input.x) > 0) or guarding
// (is_number(input.x) first) passes, because the comparison then sees two
// numbers or is never reached. A missing value is the missing-field check's
// (regostrict.go), not this one's: a comparison with an undefined operand is
// never called.
//
// Three rounds of review each found a construct the earlier syntactic
// discovery did not walk (an output argument, an import alias, a quantifier's
// domain). Reading the evaluation's own calls closes that family instead of
// its instances.

// comparedBuiltins are the ordering builtins; the infix operators compile to
// them.
var comparedBuiltins = []*ast.Builtin{ast.LessThan, ast.LessThanEq, ast.GreaterThan, ast.GreaterThanEq}

// checkedName is the twin a policy's call of b is pointed at.
func checkedName(b *ast.Builtin) string { return "__cilock_checked_" + b.Name }

var (
	typeCheckMu    sync.Mutex
	typeCheckCache = map[tracePreparedKey]*typeCheckPrepared{}
)

type typeCheckPrepared struct {
	pqs []rego.PreparedEvalQuery
}

type mistypedKey struct{}

// mistypedLog collects what the checked twins saw during one evaluation.
type mistypedLog struct {
	mu    sync.Mutex
	found map[string]bool
}

func (l *mistypedLog) add(msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.found[msg] = true
}

// refuseMistypedIfEnforced runs the comparison type check after an admit
// when EnforceRegoComparableTypes is on. Every path that admits runs it: the
// router's shared admit checks (evalbackend.go) and the lazy-input
// evaluation (lazyview_eval.go).
func refuseMistypedIfEnforced(ctx context.Context, policies []RegoPolicy, input interface{}, predicateType string, parsedInput ast.Value) error {
	if !Hardening().EnforceRegoComparableTypes {
		return nil
	}
	return refuseMistypedComparisons(ctx, policies, input, predicateType, parsedInput)
}

// refuseMistypedComparisons is called only after the engine admitted input.
// It fails closed: a set the check cannot evaluate is refused.
func refuseMistypedComparisons(ctx context.Context, policies []RegoPolicy, input interface{}, predicateType string, parsedInput ast.Value) error {
	found, err := mistypedComparisons(ctx, policies, input, predicateType, parsedInput)
	if err != nil {
		return fmt.Errorf("rego: the comparison type check could not evaluate the policy (%v); refusing", err)
	}
	if len(found) == 0 {
		return nil
	}
	return fmt.Errorf("rego %s; Rego orders values of different types by type, so the comparison does not test what it says, the deny cannot fire, and the policy admits by default; refusing. Convert the value (to_number) or check its type (is_number, is_string) first", found[0])
}

// mistypedComparisons evaluates every package's deny rules with the
// comparison builtins checked and returns what they recorded, sorted.
func mistypedComparisons(ctx context.Context, policies []RegoPolicy, input interface{}, predicateType string, parsedInput ast.Value) ([]string, error) {
	val := parsedInput
	if val == nil {
		v, err := ast.InterfaceToValue(input)
		if err != nil {
			return nil, err
		}
		val = v
	}
	prep, err := prepareTypeCheck(ctx, policies, predicateType)
	if err != nil {
		return nil, err
	}
	log := &mistypedLog{found: map[string]bool{}}
	ctx = context.WithValue(ctx, mistypedKey{}, log)
	for _, pq := range prep.pqs {
		if _, err := pq.Eval(ctx, rego.EvalParsedInput(val)); err != nil {
			return nil, err
		}
	}
	out := make([]string, 0, len(log.found))
	for msg := range log.found {
		out = append(out, msg)
	}
	sort.Strings(out)
	return out, nil
}

// prepareTypeCheck compiles policies with every comparison call pointed at
// its checked twin, and prepares one deny query per package.
func prepareTypeCheck(ctx context.Context, policies []RegoPolicy, predicateType string) (*typeCheckPrepared, error) {
	key := tracePreparedKey{set: lintSetKey(policies), predicateType: predicateType}
	typeCheckMu.Lock()
	cached, ok := typeCheckCache[key]
	typeCheckMu.Unlock()
	if ok {
		return cached, nil
	}
	var paths []string
	seen := map[string]bool{}
	modules := map[string]*ast.Module{}
	for i, p := range policies {
		m, err := ast.ParseModule(p.Name, string(p.Module))
		if err != nil {
			return nil, err
		}
		// Keyed by position: two policies may share a Name.
		modules[fmt.Sprintf("%d:%s", i, p.Name)] = m
		path := m.Package.Path.String()
		if !seen[path] {
			seen[path] = true
			paths = append(paths, path+".deny")
		}
	}
	caps := restrictedCapabilities()
	opts := []func(*rego.Rego){
		rego.Store(regoDataStore(predicateType)),
		rego.StrictBuiltinErrors(true),
	}
	for _, b := range comparedBuiltins {
		twin := &ast.Builtin{Name: checkedName(b), Decl: b.Decl}
		caps.Builtins = append(caps.Builtins, twin)
		opts = append(opts, rego.Function2(&rego.Function{Name: twin.Name, Decl: types.NewFunction(types.Args(types.A, types.A), types.B)}, checkedComparison(b)))
	}
	compiler := ast.NewCompiler().WithCapabilities(caps)
	compiler.Compile(modules)
	if compiler.Failed() {
		return nil, compiler.Errors
	}
	pointAtCheckedTwins(compiler)
	built := &typeCheckPrepared{}
	for _, path := range paths {
		pq, err := rego.New(append(opts,
			rego.Compiler(compiler),
			rego.Capabilities(caps),
			rego.Query(path),
		)...).PrepareForEval(ctx)
		if err != nil {
			return nil, err
		}
		built.pqs = append(built.pqs, pq)
	}
	typeCheckMu.Lock()
	defer typeCheckMu.Unlock()
	if len(typeCheckCache) < failOpenLintCacheMax {
		typeCheckCache[key] = built
	}
	return built, nil
}

// pointAtCheckedTwins re-points, in the compiled modules, every call of a
// comparison builtin (and a `with` target naming one) at its checked twin.
// It runs after compilation, which has already lowered every spelling (infix,
// output argument, nested call, `some ... in`, a quantifier's domain) to a
// call term, so no construct can carry a comparison past it. The compiler is
// this check's own; the evaluator's is not touched.
func pointAtCheckedTwins(compiler *ast.Compiler) {
	twins := map[string]ast.Ref{}
	for _, b := range comparedBuiltins {
		twins[b.Ref().String()] = ast.Ref{ast.VarTerm(checkedName(b))}
	}
	for _, m := range compiler.Modules {
		ast.WalkTerms(m, func(t *ast.Term) bool {
			if ref, ok := t.Value.(ast.Ref); ok {
				if twin, ok := twins[ref.String()]; ok {
					t.Value = twin.Copy()
				}
			}
			return false
		})
	}
}

// checkedComparison is b's checked twin: it records an operand pair of
// different types and returns b's own result.
func checkedComparison(b *ast.Builtin) rego.Builtin2 {
	return func(bctx rego.BuiltinContext, a, c *ast.Term) (*ast.Term, error) {
		if ast.TypeName(a.Value) != ast.TypeName(c.Value) {
			if log, ok := bctx.Context.Value(mistypedKey{}).(*mistypedLog); ok {
				log.add(describeMistyped(bctx.Location, b, a.Value, c.Value))
			}
		}
		cmp := ast.Compare(a.Value, c.Value)
		var res bool
		switch b.Name {
		case ast.LessThan.Name:
			res = cmp < 0
		case ast.LessThanEq.Name:
			res = cmp <= 0
		case ast.GreaterThan.Name:
			res = cmp > 0
		case ast.GreaterThanEq.Name:
			res = cmp >= 0
		}
		return ast.BooleanTerm(res), nil
	}
}

// describeMistyped names the comparison by its source location and text, so
// the operands' provenance (input.approvals, a local alias) reads as the
// author wrote it, and both operands by value and type.
func describeMistyped(loc *ast.Location, b *ast.Builtin, a, c ast.Value) string {
	what := "a " + b.Name + " comparison"
	if loc != nil {
		what = fmt.Sprintf("%s:%d: `%s`", loc.File, loc.Row, string(loc.Text))
	}
	return fmt.Sprintf("%s compares %s with %s, which orders values of different types", what, describeOperand(a), describeOperand(c))
}

// describeOperand renders a scalar by value (`the number 0`, `the string
// "1"`) and anything else by type, then its type.
func describeOperand(v ast.Value) string {
	t := ast.TypeName(v)
	switch v.(type) {
	case ast.Number, ast.String, ast.Boolean:
		return fmt.Sprintf("the %s %s (of type %s)", t, v.String(), t)
	case ast.Null:
		return "null (of type null)"
	}
	return fmt.Sprintf("a value of type %s", t)
}
