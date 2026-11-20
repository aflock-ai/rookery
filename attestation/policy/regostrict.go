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
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
)

// A deny body that reads a field the attestor did not emit is undefined, so
// the deny never fires and the step passes (#9820 E1). The engine is
// deny-only, so that silence reads exactly like a clean pass. When the engine
// admits, refuseUndefinedDenyReads asks Rego itself whether any read the
// admit depended on was undefined, for the bindings the body actually had:
//
//   - every input read a deny body makes in a comparison, call or
//     assignment, outside comprehensions and `every` (whose bodies are
//     empty, not undefined, on a missing field), including reads through a
//     variable bound to input (`c := input.jwt.claims; c.ref`, `some it in
//     input.items; it.status`); and
//   - every read inside a negation the fail-open lint (regolint.go) reports,
//     including one in a helper rule that deny reaches.
//
// For each such read R of expression j, a probe rule is added to the
// module: the body's expressions before j, then "R is undefined". Variables
// in R that nothing before j binds (the `_` in input.items[_].status) are
// iterated over the collection that exists, so one element missing the
// field is caught even when another has it, and a dynamic key
// (input.values[input.required], or a key bound earlier) is judged for the
// key the body actually used. A probe that fires turns the admit into an
// error that names the read.
//
// A bare reference is a condition, not a read: `input.x` alone denies only
// when the field is present, and it guards later reads of the same path
// because a probe's body copies it. `not input.x` tests absence and is not
// probed. Helper rules may read optional fields positively; that is how the
// shipped policies tell input shapes apart. An optional field read in a deny
// body belongs in object.get with a default.
//
// There is no warn mode: a policy that trips this has to be fixed.

// strictNames are the identifiers the probes add to a policy's package and
// bodies. They share one prefix, picked per policy set so that no variable,
// rule name or string in any module of the set starts with it (#19943). A
// policy that spells a generated name can then neither merge a rule into a
// probe's nor bind a probe's variable. A fixed reserved prefix would only
// make that unlikely: Rego lets a policy write any identifier.
type strictNames struct {
	prefix                         string
	probe, guard, value, msg, bval string
	branches                       int
}

// strictNameBase is the prefix tried first; a taken one gets a number.
const strictNameBase = "__cilock_strict"

func newStrictNames(mods []*ast.Module) *strictNames {
	used := policyIdentifiers(mods)
	prefix := strictNameBase + "_"
	for k := 1; prefixTaken(used, prefix); k++ {
		prefix = fmt.Sprintf("%s%d_", strictNameBase, k)
	}
	return &strictNames{
		prefix: prefix,
		probe:  prefix + "probe",
		guard:  prefix + "guard",
		value:  prefix + "value",
		msg:    prefix + "msg",
		bval:   prefix + "branch_value",
	}
}

// branch returns a fresh name for a generated branch rule. Modules that share
// a package merge their rules, so the count is per set, not per module.
func (n *strictNames) branch() string {
	n.branches++
	return fmt.Sprintf("%sbranch_%d", n.prefix, n.branches)
}

// prefixTaken reports whether any identifier starts with prefix. Each
// identifier blocks at most one numbered prefix (the character after the
// number is "_"), so the search ends within len(used)+1 tries.
func prefixTaken(used map[string]bool, prefix string) bool {
	for id := range used {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	return false
}

// policyIdentifiers returns every variable and string in mods: rule names,
// rule head paths (`a.b := 1`, which the AST visitors do not walk), package
// paths, import aliases, body variables and string keys. A generated name
// equal to none of them is no rule, package or variable the policy wrote.
func policyIdentifiers(mods []*ast.Module) map[string]bool {
	used := map[string]bool{}
	vis := ast.NewGenericVisitor(func(x any) bool {
		switch v := x.(type) {
		case ast.Var:
			used[string(v)] = true
		case ast.String:
			used[string(v)] = true
		}
		return false
	})
	for _, m := range mods {
		vis.Walk(m)
		for _, r := range m.Rules {
			for rule := r; rule != nil; rule = rule.Else {
				vis.Walk(rule.Head.Ref())
			}
		}
	}
	return used
}

// strictProbes is the augmented module set for one policy set: the parsed
// modules with probe rules added, and the query that collects every probe.
type strictProbes struct {
	modules []*ast.Module
	// rule is the generated probe rule's name in every package.
	rule   string
	query  string
	static []staticRead
	err    error
}

var (
	strictProbesMu    sync.Mutex
	strictProbesCache = map[[32]byte]*strictProbes{}
)

// refuseUndefinedDenyReads is called only after the engine admitted input.
func refuseUndefinedDenyReads(ctx context.Context, policies []RegoPolicy, input interface{}, predicateType string, parsedInput ...ast.Value) error {
	probes := strictProbesCached(policies)
	if probes.err != nil {
		return fmt.Errorf("rego: cannot build the missing-field check (%v); refusing (#9820)", probes.err)
	}
	missing, err := probes.eval(ctx, input, predicateType, parsedInput...)
	if err != nil {
		return err
	}
	for _, s := range probes.static {
		if !everyBindingResolves(input, s.ref[1:]) {
			missing = append(missing, s.msg)
		}
	}
	if len(missing) == 0 {
		if ctx.Err() != nil {
			return ErrRegoEvaluationRefused{Code: regoRefusalCode(ctx), cause: ctx.Err()}
		}
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf("rego %s, which this attestation does not carry for the values the deny read, so the deny cannot fire and the policy admits by default; refusing (#9820). Read an optional field with object.get and a default, or test for its absence with `not`", missing[0])
}

// eval runs every probe against input, with the data the deny query had
// (regoDataStore), and returns what they report.
func (p *strictProbes) eval(ctx context.Context, input interface{}, predicateType string, parsedInput ...ast.Value) ([]string, error) {
	if p.query == "" {
		return nil, nil
	}
	opts := []func(*rego.Rego){
		rego.Input(input),
		rego.Store(regoDataStore(predicateType)),
		rego.Capabilities(restrictedCapabilities()),
		rego.StrictBuiltinErrors(true),
		rego.Query(p.query),
	}
	if len(parsedInput) > 0 {
		opts[0] = rego.ParsedInput(parsedInput[0])
	}
	for _, m := range p.modules {
		opts = append(opts, rego.ParsedModule(m.Copy()))
	}
	rs, err := rego.New(opts...).Eval(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ErrRegoEvaluationRefused{Code: regoRefusalCode(ctx), cause: err}
		}
		return nil, fmt.Errorf("rego: missing-field check failed to evaluate (%v); refusing (#9820)", err)
	}
	var missing []string
	for _, r := range rs {
		for _, e := range r.Expressions {
			if set, ok := e.Value.([]interface{}); ok {
				for _, m := range set {
					missing = append(missing, fmt.Sprint(m))
				}
			}
		}
	}
	return missing, nil
}

// staticRead is a lint finding no probe could reproduce: its negation sits in
// a function body (whose parameters a probe cannot bind), a comprehension or
// an `every`. It is checked against input without bindings, fail closed:
// every element of a collection it iterates must carry the path.
type staticRead struct {
	ref ast.Ref
	msg string
}

// everyBindingResolves reports whether rest resolves in cur for every
// binding of its variable terms. An empty array is nothing to iterate, so it
// resolves; an empty object has no key a computed lookup could find, so it
// does not.
func everyBindingResolves(cur interface{}, rest ast.Ref) bool {
	cur = forcePlaceholder(cur)
	if len(rest) == 0 {
		return true
	}
	switch key := rest[0].Value.(type) {
	case ast.String:
		obj, ok := cur.(map[string]interface{})
		if !ok {
			return false
		}
		next, ok := obj[string(key)]
		return ok && everyBindingResolves(next, rest[1:])
	case ast.Number:
		arr, ok := cur.([]interface{})
		idx, isInt := key.Int()
		if !ok || !isInt || idx < 0 || idx >= len(arr) {
			return false
		}
		return everyBindingResolves(arr[idx], rest[1:])
	default:
		return everyChild(cur, rest[1:])
	}
}

func everyChild(cur interface{}, rest ast.Ref) bool {
	cur = forcePlaceholder(cur)
	var children []interface{}
	switch c := cur.(type) {
	case map[string]interface{}:
		if len(c) == 0 {
			return false
		}
		for _, child := range c {
			children = append(children, child)
		}
	case []interface{}:
		children = c
	default:
		return false
	}
	for _, child := range children {
		if !everyBindingResolves(child, rest) {
			return false
		}
	}
	return true
}

func strictProbesCached(policies []RegoPolicy) *strictProbes {
	key := lintSetKey(policies)
	strictProbesMu.Lock()
	cached, ok := strictProbesCache[key]
	strictProbesMu.Unlock()
	if ok {
		return cached
	}
	built := buildStrictProbes(policies)
	strictProbesMu.Lock()
	defer strictProbesMu.Unlock()
	if len(strictProbesCache) < failOpenLintCacheMax {
		strictProbesCache[key] = built
	}
	return built
}

// buildStrictProbes parses each module the way the evaluator does and adds
// the probe rules. A module that does not parse gets none: the evaluator has
// already refused it. Lint findings no probe covers become static reads.
func buildStrictProbes(policies []RegoPolicy) *strictProbes {
	findings, _ := lintCached(policies)
	lintRows := map[string]map[int]bool{}
	for _, f := range findings {
		if lintRows[f.Module] == nil {
			lintRows[f.Module] = map[int]bool{}
		}
		lintRows[f.Module][f.Row] = true
	}
	out := &strictProbes{}
	covered := map[string]map[int]bool{}
	var queries []string
	seenPkg := map[string]bool{}
	order := compiledOrder(policies)
	var names []string
	var mods []*ast.Module
	for _, p := range policies {
		mod, err := ast.ParseModule(p.Name, string(p.Module))
		if err != nil || mod == nil {
			continue
		}
		names = append(names, p.Name)
		mods = append(mods, mod)
	}
	// The names are picked after reading every module: modules that share a
	// package share the rules the probes add.
	gen := newStrictNames(mods)
	out.rule = gen.probe
	for i, mod := range mods {
		name := names[i]
		b := &probeBuilder{module: name, mod: mod, names: gen, lintRows: lintRows[name], covered: map[int]bool{}, order: order}
		if err := b.build(); err != nil {
			out.err = fmt.Errorf("module %q: %w", name, err)
			return out
		}
		covered[name] = b.covered
		out.modules = append(out.modules, mod)
		pkg := mod.Package.Path.String()
		if b.probes > 0 && !seenPkg[pkg] {
			seenPkg[pkg] = true
			queries = append(queries, pkg+"."+gen.probe)
		}
	}
	out.query = strings.Join(queries, "\n")
	out.static, out.err = uncoveredFindings(findings, covered)
	return out
}

// uncoveredFindings turns each lint finding no probe reproduced into a
// static read.
func uncoveredFindings(findings []RegoFailOpenFinding, covered map[string]map[int]bool) ([]staticRead, error) {
	var out []staticRead
	for _, f := range findings {
		if covered[f.Module][f.Row] {
			continue
		}
		ref, err := ast.ParseRef(f.InputRef)
		if err != nil {
			return nil, fmt.Errorf("finding %s:%d reads %s, which cannot be checked: %w", f.Module, f.Row, f.InputRef, err)
		}
		out = append(out, staticRead{ref: ref, msg: fmt.Sprintf("%s:%d rule %s: `%s` reads %s", f.Module, f.Row, f.Rule, f.Expr, f.InputRef)})
	}
	return out, nil
}

// probeBuilder adds probe rules to one parsed module.
type probeBuilder struct {
	module   string
	mod      *ast.Module
	names    *strictNames
	lintRows map[int]bool
	covered  map[int]bool
	probes   int
	// order is where OPA's compiler puts each expression (regoorder.go).
	order orderScope
}

func (b *probeBuilder) build() error {
	rules := append([]*ast.Rule(nil), b.mod.Rules...)
	for _, rule := range rules {
		// A function body's parameters are not in scope in a probe, so its
		// findings are left to the static check.
		if rule.Default || len(rule.Head.Args) > 0 {
			continue
		}
		deny := isDenyRule(rule)
		if !deny && len(b.lintRows) == 0 {
			continue
		}
		if !deny {
			if err := b.body(nil, rule.Body, false); err != nil {
				return err
			}
			continue
		}
		if err := b.branches(rule); err != nil {
			return err
		}
	}
	return nil
}

// branches probes a deny rule's body and each `else` branch. A branch runs
// only when every earlier body was undefined, so its probes are guarded by
// `not` a generated rule per earlier body (strictNames.branch).
func (b *probeBuilder) branches(rule *ast.Rule) error {
	var guards ast.Body
	for branch := rule; branch != nil; branch = branch.Else {
		if err := b.body(guards, branch.Body, true); err != nil {
			return err
		}
		if branch.Else == nil {
			return nil
		}
		name := b.names.branch()
		held, err := parseTemplateRule(name + " { true }")
		if err != nil {
			return err
		}
		// A branch is taken only when its body holds and its value is
		// defined: `deny = prior { true }` with prior undefined goes on.
		held.Body = branch.Body.Copy()
		if branch.Head.Value != nil {
			held.Body = append(held.Body, ast.Equality.Expr(ast.VarTerm(b.names.bval), branch.Head.Value.Copy()))
		}
		for i, e := range held.Body {
			e.Index = i
		}
		held.Module = b.mod
		b.mod.Rules = append(b.mod.Rules, held)
		skipped := ast.NewExpr(ast.VarTerm(name))
		skipped.Negated = true
		guards = append(guards, skipped)
	}
	return nil
}

// bodyState tracks, while walking a body in order, the variables bound to
// input and the variables any earlier expression binds.
type bodyState struct {
	aliases map[ast.Var]bool
	bound   ast.VarSet
}

func (b *probeBuilder) body(guards, body ast.Body, deny bool) error {
	// Walk the body in the order OPA evaluates it (regoorder.go), so a
	// probe's prefix binds what it uses and an alias bound after its use is
	// known as one.
	body = safeOrder(body, b.order)
	st := &bodyState{aliases: map[ast.Var]bool{}, bound: ast.NewVarSet()}
	for j, expr := range body {
		if b.probeable(expr, deny) {
			prefix := append(append(ast.Body{}, guards...), body[:j]...)
			if err := b.probeExpr(prefix, st, expr); err != nil {
				return err
			}
		}
		st.record(expr)
	}
	return nil
}

// probeExpr adds the probes for expr's reads after prefix: its terms' reads
// under its `with` modifiers, the modifiers' own reads outside them.
func (b *probeBuilder) probeExpr(prefix ast.Body, st *bodyState, expr *ast.Expr) error {
	terms, mods := st.exprReads(expr)
	for _, ref := range terms {
		if err := b.addProbes(prefix, ref, st.bound, exprRow(expr), expr.With); err != nil {
			return err
		}
	}
	for _, ref := range mods {
		if err := b.addProbes(prefix, ref, st.bound, exprRow(expr), nil); err != nil {
			return err
		}
	}
	if expr.Negated && len(terms)+len(mods) > 0 {
		b.covered[exprRow(expr)] = true
	}
	return nil
}

// probeable reports whether expr's reads are checked: a positive, non-bare
// expression in a deny body, or a negation the fail-open lint reported.
func (b *probeBuilder) probeable(expr *ast.Expr, deny bool) bool {
	if expr.Negated {
		return b.lintRows[exprRow(expr)]
	}
	if _, isSome := expr.Terms.(*ast.SomeDecl); isSome {
		return deny
	}
	return deny && !isRefTerm(expr)
}

// inputRefs returns the refs in expr, outside closures, rooted at input or at
// a variable bound to input.
func (st *bodyState) inputRefs(expr *ast.Expr) []ast.Ref {
	var out []ast.Ref
	walkRefs(expr, true, func(ref ast.Ref) {
		if len(ref) < 2 {
			return
		}
		if ref[0].Equal(ast.InputRootDocument) {
			out = append(out, ref)
			return
		}
		if v, ok := ref[0].Value.(ast.Var); ok && st.aliases[v] {
			out = append(out, ref)
		}
	})
	return out
}

// exprReads splits expr's input reads into those its terms make, which run
// under its `with` modifiers, and those the modifiers' values make, which
// read the input outside them (`with input as input.scan` reads the root's
// scan).
func (st *bodyState) exprReads(expr *ast.Expr) (terms, mods []ast.Ref) {
	bare := *expr
	bare.With = nil
	terms = st.inputRefs(&bare)
	for _, w := range expr.With {
		mods = append(mods, st.inputRefs(ast.NewExpr(w.Value))...)
	}
	return terms, mods
}

// record updates the aliases and bound variables after expr.
func (st *bodyState) record(expr *ast.Expr) {
	if some, ok := expr.Terms.(*ast.SomeDecl); ok {
		for _, sym := range some.Symbols {
			st.recordSomeIn(sym)
		}
		return
	}
	if expr.Negated {
		return
	}
	st.recordAlias(expr)
	vis := ast.NewVarVisitor().WithParams(ast.VarVisitorParams{SkipClosures: true, SkipRefHead: true})
	vis.Walk(expr)
	for v := range vis.Vars() {
		st.bound.Add(v)
	}
}

// recordSomeIn binds the variables of `some k, v in coll`; v aliases input
// when coll does. A bare `some x` declares and binds nothing.
func (st *bodyState) recordSomeIn(sym *ast.Term) {
	call, ok := sym.Value.(ast.Call)
	if !ok || len(call) < 3 {
		return
	}
	input := st.rootedAtInput(call[len(call)-1])
	elem := call[len(call)-2]
	for _, arg := range call[1 : len(call)-1] {
		v, ok := arg.Value.(ast.Var)
		if !ok {
			continue
		}
		st.bound.Add(v)
		if input && arg == elem {
			st.aliases[v] = true
		}
	}
}

// recordAlias remembers `x := input.a` (or `=`), so later reads of x.b are
// reads of input.
func (st *bodyState) recordAlias(expr *ast.Expr) {
	if !(expr.IsAssignment() || expr.IsEquality()) || len(expr.Operands()) != 2 {
		return
	}
	ops := expr.Operands()
	for i, side := range ops {
		if v, ok := side.Value.(ast.Var); ok && st.rootedAtInput(ops[1-i]) {
			st.aliases[v] = true
		}
	}
}

func (st *bodyState) rootedAtInput(t *ast.Term) bool {
	ref, ok := t.Value.(ast.Ref)
	if !ok || len(ref) == 0 {
		return false
	}
	if ref[0].Equal(ast.InputRootDocument) {
		return true
	}
	v, ok := ref[0].Value.(ast.Var)
	return ok && st.aliases[v]
}

// addProbes adds one probe per unbound-variable boundary of ref. For
// input.items[_].status (with _ unbound) that is "input.items is undefined"
// and "for some existing input.items[i], input.items[i].status is
// undefined".
func (b *probeBuilder) addProbes(prefix ast.Body, ref ast.Ref, bound ast.VarSet, row int, with []*ast.With) error {
	var cuts []int
	for k := 1; k < len(ref); k++ {
		if v, ok := ref[k].Value.(ast.Var); ok && !bound.Contains(v) {
			cuts = append(cuts, k)
		}
	}
	var guard ast.Ref
	for s := 0; s <= len(cuts); s++ {
		target := ref
		if s < len(cuts) {
			target = ref[:cuts[s]]
		}
		if len(target) >= 2 {
			if err := b.addProbe(prefix, guard, target, row, with); err != nil {
				return err
			}
		}
		if s < len(cuts) {
			guard = ref[:cuts[s]+1]
		}
	}
	return nil
}

// with is the read's own `with` modifiers: the guard and the check run under
// them, so a read under `with input as input.scan` is judged on the scan.
func (b *probeBuilder) addProbe(prefix ast.Body, guard, target ast.Ref, row int, with []*ast.With) error {
	rule, err := parseTemplateRule(b.names.probe + "[" + b.names.msg + "] { true }")
	if err != nil {
		return err
	}
	body := make(ast.Body, 0, len(prefix)+3)
	for _, e := range prefix {
		body = append(body, e.Copy())
	}
	if guard != nil {
		// Unifying with a fresh variable binds the guard's own variables,
		// iterating the part of the collection that exists.
		body = append(body, withMods(ast.Equality.Expr(ast.VarTerm(b.names.guard), ast.RefTerm(guard.Copy()...)), with))
	}
	// [] = [1 | v = target] holds exactly when target is undefined for the
	// current bindings. A negated call would not work: the compiler reads
	// target outside the `not`, so an undefined target fails the whole body.
	// It is unification only, which `with` cannot replace, so a `with count
	// as ...` on the read cannot change the probe's own answer.
	defined := ast.ArrayComprehensionTerm(ast.IntNumberTerm(1),
		ast.NewBody(ast.Equality.Expr(ast.VarTerm(b.names.value), ast.RefTerm(target.Copy()...))))
	body = append(body, withMods(ast.Equality.Expr(ast.ArrayTerm(), defined), with))
	msg := fmt.Sprintf("%s:%d: deny reads %s", b.module, row, renderRef(target))
	body = append(body, ast.Equality.Expr(ast.VarTerm(b.names.msg), ast.StringTerm(msg)))
	body = dropUnusedDeclarations(body)
	for i, e := range body {
		e.Index = i
	}
	rule.Body = body
	rule.Module = b.mod
	b.mod.Rules = append(b.mod.Rules, rule)
	b.probes++
	return nil
}

// dropUnusedDeclarations removes from body each symbol of a bare `some x`
// that no other expression of body mentions. A probe copies the deny body's
// prefix but checks only part of the read, so a variable declared there can
// go unused, and OPA refuses to compile a declared variable nothing uses
// (#19750). A declaration nothing uses binds nothing, so dropping it changes
// no answer. `some x in coll` binds x and is kept whole.
func dropUnusedDeclarations(body ast.Body) ast.Body {
	used := declarationUses(body)
	out := body[:0]
	for _, e := range body {
		some, isSome := e.Terms.(*ast.SomeDecl)
		if !isSome {
			out = append(out, e)
			continue
		}
		var keep []*ast.Term
		for _, sym := range some.Symbols {
			if v, isVar := sym.Value.(ast.Var); !isVar || used.Contains(v) {
				keep = append(keep, sym)
			}
		}
		if len(keep) > 0 {
			some.Symbols = keep
			out = append(out, e)
		}
	}
	return out
}

// declarationUses is every variable body mentions outside a bare `some`
// symbol: a bare symbol is the declaration itself, while `some v in xs[i]`
// uses i.
func declarationUses(body ast.Body) ast.VarSet {
	vis := ast.NewVarVisitor()
	for _, e := range body {
		some, isSome := e.Terms.(*ast.SomeDecl)
		if !isSome {
			vis.Walk(e)
			continue
		}
		for _, sym := range some.Symbols {
			if _, isCall := sym.Value.(ast.Call); isCall {
				vis.Walk(sym)
			}
		}
	}
	return vis.Vars()
}

// withMods returns e under copies of with.
func withMods(e *ast.Expr, with []*ast.With) *ast.Expr {
	for _, w := range with {
		e.With = append(e.With, w.Copy())
	}
	return e
}

// parseTemplateRule parses one v0 rule in a scratch package.
func parseTemplateRule(src string) (*ast.Rule, error) {
	m, err := ast.ParseModule("cilock-strict-template", "package cilock_strict_template\n"+src+"\n")
	if err != nil {
		return nil, err
	}
	if len(m.Rules) != 1 {
		return nil, fmt.Errorf("template %q parsed to %d rules", src, len(m.Rules))
	}
	return m.Rules[0], nil
}

// isRefTerm reports whether expr is a bare reference used as a condition.
func isRefTerm(expr *ast.Expr) bool {
	term, ok := expr.Terms.(*ast.Term)
	if !ok {
		return false
	}
	_, isRef := term.Value.(ast.Ref)
	return isRef
}

func isDenyRule(rule *ast.Rule) bool {
	ref := rule.Head.Ref()
	return len(ref) > 0 && ref[0].Value.Compare(ast.Var("deny")) == 0
}
