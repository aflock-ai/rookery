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

// STUDY PROTOTYPE (docs/design/planned/rego-trace-undefined.md). Not wired
// into EvaluateRegoPolicy.
//
// The syntactic missing-field check (regostrict.go) copies deny bodies into
// probe rules, so it must model aliases, `with`, `else`, helpers and variable
// scope itself. This file asks the evaluator instead: it attaches a
// topdown.QueryTracer to one evaluation of the deny rules and, at each Eval
// event, resolves the expression's references against the input document the
// engine is using at that moment, under the bindings the engine holds.
//
// What the event stream gives for free: execution order (an expression is
// only seen when the engine reaches it), the effective input (Event.Input
// reflects `with input as`), the live bindings (Event.Plug), the rules the
// engine actually entered (else branches, helpers, functions), and the
// query nesting (negation, comprehension and `every` bodies are child
// queries).
//
// What it does not give, and this file therefore supplies:
//   - A failed-by-undefined event. OPA emits Fail for an expression that was
//     undefined and for one that was false alike (eval.go evalStep, the
//     `!defined` branch), and emits nothing at all for one element of an
//     iteration whose field is missing while another element has it. The
//     missing read is found by resolving the expression's references
//     ourselves, enumerating unbound variables over the collection that
//     exists.
//   - Provenance. A reference rooted at a local variable is the input's only
//     when the variable's value is a node of the input document, which is
//     checked by identity on the evaluator's own values.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
	"github.com/open-policy-agent/opa/topdown"
)

// traceMode selects which observations refuse, so a replacement slots behind
// the flags the syntactic family uses.
type traceMode struct {
	// Reached counts reads made in helper rules, functions and
	// comprehensions the deny reaches (the mode EnforceRegoTraceUndefined
	// runs). Off, only reads in a deny rule's own body count.
	Reached bool
}

type traceScopeKind int

const (
	traceScopeTop traceScopeKind = iota
	traceScopeDeny
	traceScopeHelper
	traceScopeFunction
	traceScopeClosure
)

type traceGroupKey struct {
	parent uint64
	seq    int
}

type traceScope struct {
	kind traceScopeKind
	// parity is odd inside an odd number of negations. neg is the nearest
	// enclosing negation's scope. Whether a read there counts is settled at
	// the end, from how that negation's inner query ended.
	parity    bool
	neg       *traceScope
	parent    uint64
	cur       *ast.Expr
	evals     int
	seq       map[*ast.Expr]int // the Eval that last started each expression
	group     traceGroupKey
	succeeded bool
	hoisted   map[*ast.Expr]bool // reads the compiler lifted out of a `not`
	rule      *ast.Rule          // the rule this query is the body of, nil for a closure
}

type traceObservation struct {
	scope uint64
	group traceGroupKey
	kind  traceScopeKind
	typed bool
	// hoisted: the read sits under a `not` in the source. A helper that
	// falls back (default, else, another body) does not excuse it, because
	// the author wrote `not` believing absence was handled.
	hoisted bool
	// odd, neg: the observation sits under an odd number of negations; neg
	// is the nearest one, whose inner query ended well or not.
	odd bool
	neg *traceScope
	msg string
}

// curRead is the reference being checked, for record to describe.
type curRead struct {
	evt      *topdown.Event
	ref      ast.Ref
	base     ast.Value
	input    ast.Value
	needOwn  bool
	owned    bool
	ownKnown bool
}

// undefinedTracer implements topdown.QueryTracer.
type undefinedTracer struct {
	root     ast.Value
	mode     traceMode
	rewrite  map[ast.Var]ast.Var
	scopes   map[uint64]*traceScope
	groups   map[traceGroupKey][]uint64
	obs      []traceObservation
	seen     map[string]bool
	nodes    map[ast.Value]struct{}
	events   int
	unsolved int // with-overrides this tracer could not resolve
	checked  int // input-rooted reads examined (distinct Eval x reference)
	cur      curRead
	curHoist bool
	hoists   map[*ast.Rule]map[*ast.Expr]bool
}

func (t *undefinedTracer) Enabled() bool { return true }

// Config asks for no plugged locals: building the map for every event is the
// cost; Event.Plug resolves just the terms we need.
func (t *undefinedTracer) Config() topdown.TraceConfig {
	return topdown.TraceConfig{PlugLocalVars: false}
}

func (t *undefinedTracer) TraceEvent(evt topdown.Event) {
	t.events++
	switch evt.Op {
	case topdown.EnterOp:
		t.enter(&evt)
	case topdown.ExitOp:
		if s := t.scopes[evt.QueryID]; s != nil {
			s.succeeded = true
		}
	case topdown.EvalOp:
		if expr, ok := evt.Node.(*ast.Expr); ok {
			t.eval(&evt, expr)
		}
	case topdown.RedoOp:
		// Evaluation is lazy and backtracking: a second body of a helper is
		// entered on the Redo of the expression that called it.
		if expr, ok := evt.Node.(*ast.Expr); ok {
			if s := t.scopes[evt.QueryID]; s != nil {
				s.cur = expr
			}
		}
	}
}

func (t *undefinedTracer) enter(evt *topdown.Event) {
	s := &traceScope{parent: evt.ParentID, seq: map[*ast.Expr]int{}}
	parent := t.scopes[evt.ParentID]
	if parent != nil {
		s.parity = parent.parity
		s.neg = parent.neg
		s.group = traceGroupKey{parent: evt.ParentID, seq: parent.seq[parent.cur]}
	}
	switch n := evt.Node.(type) {
	case *ast.Rule:
		switch {
		case len(n.Head.Args) > 0:
			s.kind = traceScopeFunction
		case isDenyRule(n):
			s.kind = traceScopeDeny
		default:
			s.kind = traceScopeHelper
		}
		s.rule = n
		t.groups[s.group] = append(t.groups[s.group], evt.QueryID)
		s.hoisted = t.hoistedFor(n)
	case ast.Body:
		switch {
		case parent == nil:
			s.kind = traceScopeTop
		case parent.cur != nil && parent.cur.Negated:
			s.parity = !parent.parity
			s.neg = s
			s.kind = traceScopeClosure
		default:
			s.kind = traceScopeClosure
		}
	case *ast.Expr:
		// the domain query of an `every`
		s.kind = traceScopeClosure
	}
	t.scopes[evt.QueryID] = s
}

func (t *undefinedTracer) eval(evt *topdown.Event, expr *ast.Expr) {
	s := t.scopes[evt.QueryID]
	if s == nil {
		// Every query is entered before its first Eval (eval.go traceEnter),
		// so this is an engine change the observer was not written for.
		t.obs = append(t.obs, traceObservation{typed: true, msg: "the evaluation traced an expression in a query it never entered, so what it reads cannot be checked"})
		return
	}
	s.cur = expr
	s.evals++
	s.seq[expr] = s.evals
	if expr.Negated || s.kind == traceScopeTop {
		return
	}
	hoist := s.hoisted[expr]
	if s.kind != traceScopeDeny && !t.mode.Reached && !hoist {
		return
	}
	t.curHoist = hoist
	// A bare reference is a condition, not a read.
	if term, ok := expr.Terms.(*ast.Term); ok {
		if _, isRef := term.Value.(ast.Ref); isRef {
			return
		}
	}
	input := t.effectiveInput(evt, expr)
	if input == nil {
		if len(expr.With) == 0 {
			// The engine reported no input at all: nothing can be judged.
			t.obs = append(t.obs, traceObservation{typed: true, msg: "the evaluation reported no input document, so what the deny reads cannot be checked"})
		}
		return
	}
	walkRefs(expr.NoWith(), true, func(ref ast.Ref) {
		t.checkRef(evt, s, evt.QueryID, expr, input, ref)
	})
}

// effectiveInput is the input document the expression reads: the one the
// engine holds, or the value of a `with input as` on the expression itself
// (the engine traces Eval before it applies the modifier).
func (t *undefinedTracer) effectiveInput(evt *topdown.Event, expr *ast.Expr) ast.Value {
	var in ast.Value
	if term := evt.Input(); term != nil {
		in = term.Value
	}
	for _, w := range expr.With {
		if ref, ok := w.Target.Value.(ast.Ref); ok && ref.Equal(ast.InputRootRef) {
			v, ok := t.resolveTerm(evt, in, w.Value)
			if !ok {
				t.unresolvedWith(expr, w)
				return nil
			}
			in = v
		} else if ok && ref.HasPrefix(ast.InputRootRef) {
			v, vok := t.resolveTerm(evt, in, w.Value)
			merged, mok := overlay(in, ref[1:], v)
			if !vok || !mok {
				t.unresolvedWith(expr, w)
				return nil
			}
			in = merged
		}
	}
	return in
}

// unresolvedWith refuses: an expression whose input the observer cannot
// reconstruct cannot be judged, and skipping it would read as a pass. It
// counts in every scope and mode.
func (t *undefinedTracer) unresolvedWith(expr *ast.Expr, w *ast.With) {
	t.unsolved++
	loc, row := "", 0
	if expr.Location != nil {
		loc, row = expr.Location.File, expr.Location.Row
	}
	key := fmt.Sprintf("%p|with", expr)
	if t.seen[key] {
		return
	}
	t.seen[key] = true
	t.obs = append(t.obs, traceObservation{typed: true, msg: fmt.Sprintf("%s:%d: the `with %s` on this expression cannot be resolved, so what it reads cannot be checked", loc, row, w.Target)})
}

// overlay returns doc with the value at path (string keys only) replaced by
// v, sharing the rest of doc.
func overlay(doc ast.Value, path ast.Ref, v ast.Value) (ast.Value, bool) {
	if len(path) == 0 {
		return v, true
	}
	obj, ok := doc.(ast.Object)
	if !ok {
		return nil, false
	}
	key, ok := path[0].Value.(ast.String)
	if !ok {
		return nil, false
	}
	var child ast.Value = ast.NewObject()
	if cur := obj.Get(ast.NewTerm(key)); cur != nil {
		child = cur.Value
	}
	next, ok := overlay(child, path[1:], v)
	if !ok {
		return nil, false
	}
	out := ast.NewObject()
	_ = obj.Iter(func(k, val *ast.Term) error {
		if !k.Equal(ast.NewTerm(key)) {
			out.Insert(k, val)
		}
		return nil
	})
	out.Insert(ast.NewTerm(key), ast.NewTerm(next))
	return out, true
}

// resolveTerm evaluates a ground-after-plugging term or a reference into the
// given input.
func (t *undefinedTracer) resolveTerm(evt *topdown.Event, input ast.Value, term *ast.Term) (ast.Value, bool) {
	plugged := evt.Plug(term)
	switch v := plugged.Value.(type) {
	case ast.Ref:
		return t.resolveRef(evt, input, v)
	case ast.Var:
		return nil, false
	default:
		if plugged.IsGround() {
			return plugged.Value, true
		}
	}
	return nil, false
}

// resolveRef resolves a fully bound reference, or reports it undefined.
func (t *undefinedTracer) resolveRef(evt *topdown.Event, input ast.Value, ref ast.Ref) (ast.Value, bool) {
	base, ok := t.refBase(evt, input, ref)
	if !ok {
		return nil, false
	}
	cur := base
	for _, seg := range ref[1:] {
		p := evt.Plug(seg)
		key := p.Value
		if r, isRef := key.(ast.Ref); isRef {
			k, ok := t.resolveRef(evt, input, r)
			if !ok {
				return nil, false
			}
			key = k
		}
		if _, isVar := key.(ast.Var); isVar {
			return nil, false
		}
		next, ok := lookupValue(cur, key)
		if !ok {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

// refBase returns the value a reference starts from: the input, or the value
// of a root variable the input provably owns.
func (t *undefinedTracer) refBase(evt *topdown.Event, input ast.Value, ref ast.Ref) (ast.Value, bool) {
	if len(ref) == 0 {
		return nil, false
	}
	if ref[0].Equal(ast.InputRootDocument) {
		return input, input != nil
	}
	v, ok := ref[0].Value.(ast.Var)
	if !ok {
		return nil, false
	}
	p := evt.Plug(ast.NewTerm(v))
	if _, still := p.Value.(ast.Var); still {
		return nil, false
	}
	return p.Value, true
}

func lookupValue(cur, key ast.Value) (ast.Value, bool) {
	switch c := cur.(type) {
	case ast.Object:
		v := c.Get(ast.NewTerm(key))
		if v == nil {
			return nil, false
		}
		return v.Value, true
	case ast.Set:
		// s[x] on a set is the element x itself when it is a member.
		if c.Contains(ast.NewTerm(key)) {
			return key, true
		}
		return nil, false
	case *ast.Array:
		n, ok := key.(ast.Number)
		if !ok {
			return nil, false
		}
		i, ok := n.Int()
		if !ok || i < 0 || i >= c.Len() {
			return nil, false
		}
		return c.Elem(i).Value, true
	}
	return nil, false
}

// ownedByInput reports whether v is a node of the input document (or of the
// value `with` replaced it with). Objects, arrays and sets are compared by
// identity: the evaluator hands back the document's own nodes. Scalars carry
// no identity, so a read rooted at a scalar is not attributed to the input.
func (t *undefinedTracer) ownedByInput(v ast.Value, input ast.Value) bool {
	switch v.(type) {
	case ast.Object, *ast.Array, ast.Set:
	default:
		// A key read off a scalar is undefined whoever built the scalar.
		return true
	}
	if t.nodes == nil {
		t.nodes = map[ast.Value]struct{}{}
		t.index(t.root)
	}
	if _, ok := t.nodes[v]; ok {
		return true
	}
	if input != nil && input != t.root {
		t.indexOnce(input)
		_, ok := t.nodes[v]
		return ok
	}
	return false
}

func (t *undefinedTracer) indexOnce(v ast.Value) {
	if _, done := t.nodes[v]; done {
		return
	}
	t.index(v)
}

func (t *undefinedTracer) index(v ast.Value) {
	switch c := v.(type) {
	case ast.Object:
		t.nodes[v] = struct{}{}
		_ = c.Iter(func(_, val *ast.Term) error {
			t.index(val.Value)
			return nil
		})
	case *ast.Array:
		t.nodes[v] = struct{}{}
		c.Foreach(func(val *ast.Term) { t.index(val.Value) })
	case ast.Set:
		// Only a `with` value can hold a set. The set is the input's own
		// node, and so are its members; a set the policy builds is not.
		t.nodes[v] = struct{}{}
		c.Foreach(func(val *ast.Term) { t.index(val.Value) })
	}
}

// checkRef walks ref's path under the current bindings and records the first
// segment that is absent for any binding of its unbound variables.
func (t *undefinedTracer) checkRef(evt *topdown.Event, s *traceScope, qid uint64, expr *ast.Expr, input ast.Value, ref ast.Ref) {
	if len(ref) < 2 {
		return
	}
	base, ok := t.refBase(evt, input, ref)
	if !ok {
		return
	}
	// Ownership and the rendered path are only needed for a miss, so they
	// are settled in record, not on every read.
	t.checked++
	t.cur = curRead{evt: evt, ref: ref, base: base, input: input, needOwn: !ref[0].Equal(ast.InputRootDocument)}
	t.walk(&walkState{evt: evt, s: s, qid: qid, expr: expr, input: input, ref: ref, bound: map[ast.Var]ast.Value{}}, base, 1, t.render(ref[0]))
}

// renderFull prints the whole reference as the policy read it, with bound
// variables shown by value and unbound ones as `_`.
func (t *undefinedTracer) renderFull(evt *topdown.Event, ref ast.Ref) string {
	var b strings.Builder
	b.WriteString(t.render(ref[0]))
	for _, seg := range ref[1:] {
		p := evt.Plug(seg)
		switch v := p.Value.(type) {
		case ast.Var:
			b.WriteString("[_]")
		case ast.Ref:
			b.WriteString("[" + t.render(ast.NewTerm(v)) + "]")
		default:
			b.WriteString(renderKey(v))
		}
	}
	return b.String()
}

// walkState is one reference being walked: the event whose bindings it is
// read under and the values chosen so far for its unbound variables. A
// variable that appears twice in a path (`input.m[i][i]`) is one binding, so
// the second use looks up what the first chose.
type walkState struct {
	evt   *topdown.Event
	s     *traceScope
	qid   uint64
	expr  *ast.Expr
	input ast.Value
	ref   ast.Ref
	bound map[ast.Var]ast.Value
}

func (t *undefinedTracer) walk(w *walkState, cur ast.Value, i int, prefix string) {
	if i >= len(w.ref) {
		return
	}
	key := w.evt.Plug(w.ref[i]).Value
	if r, isRef := key.(ast.Ref); isRef {
		k, ok := t.resolveRef(w.evt, w.input, r)
		if !ok {
			t.record(w.s, w.qid, w.expr, prefix+"["+t.render(ast.NewTerm(r))+"]", false)
			return
		}
		key = k
	}
	if v, unbound := key.(ast.Var); unbound {
		if chosen, ok := w.bound[v]; ok {
			key = chosen
		} else {
			t.iterate(w, cur, v, i, prefix)
			return
		}
	}
	next, ok := lookupValue(cur, key)
	if !ok {
		t.record(w.s, w.qid, w.expr, prefix+renderKey(key), false)
		return
	}
	t.walk(w, next, i+1, prefix+renderKey(key))
}

// iterate binds v to each key (member, for a set) of cur in turn and walks
// the rest of the path under that binding.
func (t *undefinedTracer) iterate(w *walkState, cur ast.Value, v ast.Var, i int, prefix string) {
	each := func(k, child ast.Value) {
		w.bound[v] = k
		t.walk(w, child, i+1, prefix+"[_]")
		delete(w.bound, v)
	}
	switch c := cur.(type) {
	case ast.Object:
		_ = c.Iter(func(k, val *ast.Term) error {
			each(k.Value, val.Value)
			return nil
		})
	case *ast.Array:
		for idx := 0; idx < c.Len(); idx++ {
			each(ast.IntNumberTerm(idx).Value, c.Elem(idx).Value)
		}
	case ast.Set:
		// s[x] on a set binds x to each member, which is also the value.
		c.Foreach(func(val *ast.Term) { each(val.Value, val.Value) })
	default:
		t.record(w.s, w.qid, w.expr, prefix+"[_]", false)
	}
}

func renderKey(key ast.Value) string {
	if s, ok := key.(ast.String); ok {
		str := string(s)
		if ast.IsVarCompatibleString(str) {
			return "." + str
		}
	}
	return "[" + key.String() + "]"
}

// render prints a root term with the policy's own variable names.
func (t *undefinedTracer) render(term *ast.Term) string {
	if v, ok := term.Value.(ast.Var); ok {
		if orig, ok := t.rewrite[v]; ok {
			return string(orig)
		}
		if v.IsGenerated() {
			return "_"
		}
	}
	return term.String()
}

func (t *undefinedTracer) record(s *traceScope, qid uint64, expr *ast.Expr, path string, typed bool) {
	loc := ""
	row := 0
	if expr.Location != nil {
		loc = expr.Location.File
		row = expr.Location.Row
	}
	if t.cur.needOwn && !typed {
		if !t.cur.ownKnown {
			t.cur.owned, t.cur.ownKnown = t.ownedByInput(t.cur.base, t.cur.input), true
		}
		if !t.cur.owned {
			return
		}
	}
	// One observation per read per invocation: forgiveness and negation
	// depend on the scope the read ran in, so the same expression reached
	// through two calls is two observations.
	key := fmt.Sprintf("%p|%d|%s", expr, qid, path)
	if t.seen[key] {
		return
	}
	t.seen[key] = true
	full := path
	if !typed {
		full = t.renderFull(t.cur.evt, t.cur.ref)
	}
	msg := fmt.Sprintf("%s:%d: deny reads %s (%s is absent)", loc, row, full, path)
	t.obs = append(t.obs, traceObservation{scope: qid, group: s.group, kind: s.kind, typed: typed, hoisted: t.curHoist && !typed, odd: s.parity, neg: s.neg, msg: msg})
}

// hoistedFor finds, in one compiled rule body, the expressions that bind a
// value some `not` later consumes. The compiler lifts a read out of a
// negation into such an expression, which is why a missing field fails the
// body instead of satisfying the `not`. The set is derived from the rule
// the engine entered, once per rule.
func (t *undefinedTracer) hoistedFor(rule *ast.Rule) map[*ast.Expr]bool {
	if t.hoists == nil {
		t.hoists = map[*ast.Rule]map[*ast.Expr]bool{}
	}
	if h, ok := t.hoists[rule]; ok {
		return h
	}
	consumed := negationConsumedVars(rule.Body)
	out := map[*ast.Expr]bool{}
	for _, e := range rule.Body {
		if !e.Negated && bindsAny(e, consumed) {
			out[e] = true
		}
	}
	t.hoists[rule] = out
	return out
}

func exprVarSet(e *ast.Expr) ast.VarSet {
	vis := ast.NewVarVisitor().WithParams(ast.VarVisitorParams{SkipClosures: true})
	vis.Walk(e)
	return vis.Vars()
}

// bindsAny reports whether e mentions a compiler-generated variable in set.
func bindsAny(e *ast.Expr, set ast.VarSet) bool {
	for v := range exprVarSet(e) {
		if v.IsGenerated() && set.Contains(v) {
			return true
		}
	}
	return false
}

// negationConsumedVars is every generated variable a `not` in body reads,
// directly or through the calls that derived it (`not count(input.a) > 0`
// lifts the read, then count).
func negationConsumedVars(body ast.Body) ast.VarSet {
	consumed := ast.NewVarSet()
	for _, e := range body {
		if e.Negated {
			consumed.Update(exprVarSet(e))
		}
	}
	for changed := true; changed; {
		changed = false
		for _, e := range body {
			if e.Negated || !bindsAny(e, consumed) {
				continue
			}
			for v := range exprVarSet(e) {
				if v.IsGenerated() && !consumed.Contains(v) {
					consumed.Add(v)
					changed = true
				}
			}
		}
	}
	return consumed
}

// verdict returns the observations that refuse. Absence is forgiven only
// with a proof, and two proofs exist:
//
//   - A helper's read is forgiven when another body of the same complete
//     value, called from the same place, was defined: that is how a policy
//     spells "this field is optional" (several bodies, else, default). The
//     bodies of a partial set or object rule add up instead of standing in
//     for each other, so nothing is forgiven across them. A deny rule gets no
//     forgiveness, since falling through to the empty set is the fail-open.
//   - A read under a `not` whose inner query failed is the author's test for
//     absence, when the negation is not inside an aggregate or a
//     comprehension. There the failed `not` changes what the aggregate
//     counts, so the read is refused (and the probe check, which also runs,
//     sees it from its own side).
func (t *undefinedTracer) verdict() []string {
	var out []string
	for _, o := range t.obs {
		if !o.typed && o.odd && o.neg != nil && !o.neg.succeeded && !t.closureAbove(o.scope) {
			continue
		}
		if !o.typed && !o.hoisted && o.kind != traceScopeDeny {
			if t.siblingDefined(o) {
				continue
			}
		}
		out = append(out, o.msg)
	}
	sort.Strings(out)
	return out
}

// closureAbove reports whether a comprehension, `every` or another closure
// that is not a negation body encloses the scope, up to the top query.
func (t *undefinedTracer) closureAbove(id uint64) bool {
	// The top query is its own parent, so stop when a step does not climb.
	for s := t.scopes[id]; s != nil; {
		if s.kind == traceScopeClosure && s.neg != s {
			return true
		}
		if s.parent == id {
			break
		}
		id = s.parent
		s = t.scopes[id]
	}
	return false
}

// completeValue reports whether the rule defines one value (a complete rule
// or a function) rather than adding to a set or object.
func completeValue(r *ast.Rule) bool {
	return r != nil && r.Head != nil && r.Head.Key == nil && r.Head.Value != nil && r.Head.Ref().IsGround()
}

// qualifiedRule names a rule by its package path, its head reference and its
// arity. A head reference is relative to the package, so `value` in two
// packages is two rules; only a rule whose package is known can be named, and
// a rule that cannot be named is never anyone's sibling.
func qualifiedRule(r *ast.Rule) (string, bool) {
	if r == nil || r.Head == nil || r.Module == nil || r.Module.Package == nil {
		return "", false
	}
	return fmt.Sprintf("%s|%s|%d", r.Module.Package.Path, r.Head.Ref(), len(r.Head.Args)), true
}

// siblingDefined reports whether another body of the same complete value,
// entered from the same call, defined a value.
func (t *undefinedTracer) siblingDefined(o traceObservation) bool {
	own := t.scopes[o.scope]
	if own == nil || !completeValue(own.rule) {
		return false
	}
	for _, id := range t.groups[o.group] {
		if id == o.scope {
			continue
		}
		sib := t.scopes[id]
		if sib == nil || !sib.succeeded || !completeValue(sib.rule) {
			continue
		}
		ownID, ok := qualifiedRule(own.rule)
		sibID, sok := qualifiedRule(sib.rule)
		if ok && sok && ownID == sibID {
			return true
		}
	}
	return false
}

// traceUndefinedReads evaluates the deny rules of policies against input
// under the tracer and returns what the tracer saw refuse. The caller has
// already established that the engine admitted.
type tracePrepared struct {
	// pqs holds one query per package. Joined into one newline-separated
	// query they are a conjunction: a package whose deny is undefined would
	// end the evaluation before the next package's reads were traced.
	pqs     []rego.PreparedEvalQuery
	rewrite map[ast.Var]ast.Var
}

type tracePreparedKey struct {
	set           [32]byte
	predicateType string
}

var (
	tracePreparedMu    sync.Mutex
	tracePreparedCache = map[tracePreparedKey]*tracePrepared{}
)

// prepareTrace compiles the policy set once, as strictProbesCached does for
// the probe modules.
func prepareTrace(ctx context.Context, policies []RegoPolicy, predicateType string) (*tracePrepared, error) {
	key := tracePreparedKey{set: lintSetKey(policies), predicateType: predicateType}
	tracePreparedMu.Lock()
	cached, ok := tracePreparedCache[key]
	tracePreparedMu.Unlock()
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
		// Keyed by position: two policies may share a Name, and the later
		// would replace the earlier, whose deny would then never be traced.
		modules[fmt.Sprintf("%d:%s", i, p.Name)] = m
		path := m.Package.Path.String()
		if !seen[path] {
			seen[path] = true
			paths = append(paths, path+".deny")
		}
	}
	compiler := ast.NewCompiler().WithCapabilities(restrictedCapabilities())
	compiler.Compile(modules)
	if compiler.Failed() {
		return nil, compiler.Errors
	}
	built := &tracePrepared{rewrite: compiler.RewrittenVars}
	for _, path := range paths {
		pq, err := rego.New(
			rego.Compiler(compiler),
			rego.Store(regoDataStore(predicateType)),
			rego.Capabilities(restrictedCapabilities()),
			rego.StrictBuiltinErrors(true),
			rego.Query(path),
		).PrepareForEval(ctx)
		if err != nil {
			return nil, err
		}
		built.pqs = append(built.pqs, pq)
	}
	tracePreparedMu.Lock()
	defer tracePreparedMu.Unlock()
	if len(tracePreparedCache) < failOpenLintCacheMax {
		tracePreparedCache[key] = built
	}
	return built, nil
}

// traceUndefinedReads evaluates the deny rules of policies against input
// under the tracer and returns what the tracer saw refuse. The caller has
// already established that the engine admitted.
func traceUndefinedReads(ctx context.Context, policies []RegoPolicy, input interface{}, predicateType string, mode traceMode) ([]string, error) {
	val, err := ast.InterfaceToValue(input)
	if err != nil {
		return nil, err
	}
	prep, err := prepareTrace(ctx, policies, predicateType)
	if err != nil {
		return nil, err
	}
	var out []string
	// One evaluation, and one tracer, per package: query ids are only
	// unique within an evaluation.
	for _, pq := range prep.pqs {
		tr := &undefinedTracer{
			root:    val,
			mode:    mode,
			rewrite: prep.rewrite,
			scopes:  map[uint64]*traceScope{},
			groups:  map[traceGroupKey][]uint64{},
			seen:    map[string]bool{},
		}
		// Indexing off: the index skips a rule whose `input.x == "v"` cannot
		// match without ever evaluating it, which would hide a missing x.
		if _, err := pq.Eval(ctx, rego.EvalParsedInput(val), rego.EvalQueryTracer(tr), rego.EvalRuleIndexing(false)); err != nil {
			return nil, err
		}
		out = append(out, tr.verdict()...)
	}
	sort.Strings(out)
	return out, nil
}

// refuseUndefinedByTrace is refuseUndefinedDenyReads over the trace.
func refuseUndefinedByTrace(ctx context.Context, policies []RegoPolicy, input interface{}, predicateType string, mode traceMode) error {
	missing, err := traceUndefinedReads(ctx, policies, input, predicateType, mode)
	if err != nil {
		return fmt.Errorf("rego: trace check failed to evaluate (%v); refusing (#9820)", err)
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("rego %s, which this attestation does not carry for the values the deny read, so the deny cannot fire and the policy admits by default; refusing (#9820)",
		missing[0])
}

// refuseUndefinedReads is the missing-field check rego.go runs after the
// engine admits. The probe check always runs. With EnforceRegoTraceUndefined
// on the observer runs as well and a refusal from either refuses: the
// observer complements the probes, it does not replace them. A typed
// evaluation refusal (timeout, memory) is returned as is. It is a function
// so the call site in rego.go stays one line (the formal model cites that
// span).
func refuseUndefinedReads(ctx context.Context, policies []RegoPolicy, input interface{}, predicateType string, parsedInput ast.Value) error {
	return refuseUndefinedWithProbe(ctx, policies, func() interface{} { return input }, predicateType, refuseUndefinedDenyReads(ctx, policies, input, predicateType, parsedInput))
}

// refuseUndefinedWithProbe is refuseUndefinedReads given the probe's answer, so
// a backend that computes the probe itself (AdmitProber) shares the observer
// and the way the two refusals combine. input is a function so a backend that
// holds the evidence as a tape does not materialize it unless the observer runs.
func refuseUndefinedWithProbe(ctx context.Context, policies []RegoPolicy, input func() interface{}, predicateType string, probeErr error) error {
	if !Hardening().EnforceRegoTraceUndefined {
		return probeErr
	}
	traceErr := refuseUndefinedByTrace(ctx, policies, input(), predicateType, traceMode{Reached: true})
	switch {
	case probeErr == nil:
		return traceErr
	case traceErr == nil:
		return probeErr
	}
	var refused ErrRegoEvaluationRefused
	if errors.As(probeErr, &refused) {
		return probeErr
	}
	if errors.As(traceErr, &refused) {
		return traceErr
	}
	return fmt.Errorf("%s; the trace check also refuses: %s", probeErr.Error(), traceErr.Error())
}
