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
	"github.com/open-policy-agent/opa/ast"
)

// stepsNeed is the part of input.steps a step's rego modules can read, found
// by reading the modules, never by guessing (#19083). A module reaches input
// only through a ref rooted at `input`; if every such ref names its step and
// its attestation type with string literals, the rest of input.steps cannot
// influence any result, and need not be decoded, converted or held.
//
// all is the default and the fallback: it means "build input.steps in full,
// as before". It is set by anything this analysis does not positively
// understand: a bare `input`, `input.steps` or `input.steps[x]` taken as a
// value or indexed by a variable, a step named by a variable, an `import`
// of input, a `with` that targets input, a module that does not parse, a
// missing-field probe that could not be built.
// regoInputVar is the root of every read of the evaluation input.
const regoInputVar = ast.Var("input")

// The input keys and collection-entry field the analysis names.
const (
	regoStepsKey        = "steps"
	regoAttestationsKey = "attestations"
)

type stepsNeed struct {
	all   bool
	steps map[string]*stepNeed

	// Per rule: a variable bound once to a collections entry and used only
	// as the head of refs with a literal field name (aliasHeads), and the
	// binding's right-hand side, which is then not a use of the entry as a
	// value (aliasRHS).
	aliasHeads map[ast.Var]string
	aliasRHS   map[*ast.Term]string
}

// stepNeed is what one step contributes. The step's legacy view
// (input.steps.<s>.<type>) and its .collections view are tracked apart,
// because a policy usually reads only one of them.
type stepNeed struct {
	whole bool            // the step is used as a value: keep all of it
	types map[string]bool // legacy keys read: input.steps.<s>.<type>...
	coll  collectionsNeed // input.steps.<s>.collections...
}

// collectionsNeed is what a policy reads from the step's collections list.
type collectionsNeed struct {
	whole     bool            // an entry or the list is used as a value
	used      bool            // some ref reaches into the list
	fields    map[string]bool // entry fields other than attestations
	atts      map[string]bool // attestation types read via attestations.<type>
	attsWhole bool            // the attestations map is used as a value, or indexed by a variable
}

func newStepsNeed() *stepsNeed { return &stepsNeed{steps: map[string]*stepNeed{}} }

func fullStepsNeed() *stepsNeed { return &stepsNeed{all: true} }

func (n *stepsNeed) step(name string) *stepNeed {
	s := n.steps[name]
	if s == nil {
		s = &stepNeed{types: map[string]bool{}, coll: collectionsNeed{fields: map[string]bool{}, atts: map[string]bool{}}}
		n.steps[name] = s
	}
	return s
}

// wants reports whether the step's legacy key attType must be built.
func (n *stepsNeed) wantsType(step, attType string) bool {
	if n == nil || n.all {
		return true
	}
	s := n.steps[step]
	return s != nil && (s.whole || s.types[attType])
}

// wantsStep reports whether anything of the step must be built.
func (n *stepsNeed) wantsStep(step string) bool {
	if n == nil || n.all {
		return true
	}
	return n.steps[step] != nil
}

// wantsCollection reports whether the step's .collections list must be built.
func (n *stepsNeed) wantsCollections(step string) bool {
	if n == nil || n.all {
		return true
	}
	s := n.steps[step]
	return s != nil && (s.whole || s.coll.whole || s.coll.used)
}

// wantsCollectionAttestation reports whether attType is kept in each
// collections entry's attestations map.
func (n *stepsNeed) wantsCollectionAttestation(step, attType string) bool {
	if n == nil || n.all {
		return true
	}
	s := n.steps[step]
	return s != nil && (s.whole || s.coll.whole || s.coll.attsWhole || s.coll.atts[attType])
}

// wantsEntryField reports whether an entry field other than attestations
// (reference, name, tsaTime) is kept.
func (n *stepsNeed) wantsEntryField(step, field string) bool {
	if n == nil || n.all {
		return true
	}
	s := n.steps[step]
	return s != nil && (s.whole || s.coll.whole || s.coll.fields[field])
}

// wantsAnyCollectionAttestation reports whether the attestations map of an
// entry is kept at all.
func (n *stepsNeed) wantsAttestationsMap(step string) bool {
	if n == nil || n.all {
		return true
	}
	s := n.steps[step]
	return s != nil && (s.whole || s.coll.whole || s.coll.attsWhole || len(s.coll.atts) > 0)
}

// analyzeStepsNeed reads the modules the way the evaluator parses them, and
// the static reads of the missing-field check built from them, and returns
// what they can read of input.steps. No modules, or any doubt, is the full need.
func analyzeStepsNeed(policies []RegoPolicy) *stepsNeed {
	if len(policies) == 0 {
		return fullStepsNeed()
	}
	need := newStepsNeed()
	for _, p := range policies {
		mod, err := ast.ParseModule(p.Name, string(p.Module))
		if err != nil || mod == nil {
			return fullStepsNeed()
		}
		need.addModule(mod)
		if need.all {
			return need
		}
	}
	probes := strictProbesCached(policies)
	if probes.err != nil {
		return fullStepsNeed()
	}
	// The probe modules are not read for refs. Each probe asks only whether a
	// ref that already appears in the original module, or a prefix of it, is
	// defined, and a prefix of a kept path is kept: the step, the collections
	// list, each entry and its attestations map all exist in the selective
	// context whenever they exist in the full one (rego_steps_need_test.go
	// pins the probe's verdict and message against the full context).
	for _, s := range probes.static {
		need.walk(ast.NewTerm(s.ref))
	}
	if need.all {
		return fullStepsNeed()
	}
	return need
}

// mergeStepsNeed is the union of what several policy sets read.
func mergeStepsNeed(a, b *stepsNeed) *stepsNeed {
	if a == nil || b == nil || a.all || b.all {
		return fullStepsNeed()
	}
	out := newStepsNeed()
	for _, src := range []*stepsNeed{a, b} {
		for name, s := range src.steps {
			d := out.step(name)
			d.whole = d.whole || s.whole
			for t := range s.types {
				d.types[t] = true
			}
			d.coll.whole = d.coll.whole || s.coll.whole
			d.coll.used = d.coll.used || s.coll.used
			d.coll.attsWhole = d.coll.attsWhole || s.coll.attsWhole
			for f := range s.coll.fields {
				d.coll.fields[f] = true
			}
			for t := range s.coll.atts {
				d.coll.atts[t] = true
			}
		}
	}
	return out
}

// addModule records every read of input the module can make.
func (n *stepsNeed) addModule(mod *ast.Module) {
	for _, imp := range mod.Imports {
		if rootIsInput(imp.Path) {
			n.all = true
			return
		}
	}
	n.walkWithAliases(mod)
}

// walkWithAliases walks the module rule by rule so a variable bound to a
// collections entry can be followed within its own rule.
func (n *stepsNeed) walkWithAliases(mod *ast.Module) {
	globals := moduleGlobalNames(mod)
	for _, rule := range mod.Rules {
		n.aliasHeads, n.aliasRHS = findEntryAliases(rule, globals)
		n.walk(rule)
		n.aliasHeads, n.aliasRHS = nil, nil
		if n.all {
			return
		}
	}
	// Outside the rules (package, imports, annotations) there are no refs to
	// input; walk it plainly for a stray `input`.
	n.walk(mod.Package)
}

// walk visits every node under x. A ref is classified whole and its own
// subterms (index expressions, a call head) are visited in turn, so a read
// hidden in an index is not missed. A bare `input` variable, or a `with` that
// targets input, sets all.
func (n *stepsNeed) walk(x interface{}) {
	ast.NewGenericVisitor(func(node interface{}) bool {
		if n.all {
			return true
		}
		switch v := node.(type) {
		case *ast.With:
			if rootIsInput(v.Target) {
				n.all = true
				return true
			}
		case *ast.Term:
			return n.visitTerm(v)
		}
		return false
	}).Walk(x)
}

// visitTerm handles a term the walk reached; it returns true when the term's
// children have been dealt with here.
func (n *stepsNeed) visitTerm(t *ast.Term) bool {
	if stepName, ok := n.aliasRHS[t]; ok {
		n.step(stepName).coll.used = true // the entry is bound, not used as a value
		if ref, isRef := t.Value.(ast.Ref); isRef {
			n.walkRefTerms(ref)
		}
		return true
	}
	switch tv := t.Value.(type) {
	case ast.Ref:
		if head, isVar := tv[0].Value.(ast.Var); isVar {
			if stepName, aliased := n.aliasHeads[head]; aliased {
				n.step(stepName).coll.addEntryRead(tv)
				n.walkRefTerms(tv)
				return true
			}
		}
		n.addRef(tv)
		if _, isVar := tv[0].Value.(ast.Var); !isVar {
			n.walk(tv[0]) // a call head holds refs
		}
		n.walkRefTerms(tv)
		return true
	case ast.Var:
		if tv == regoInputVar {
			n.all = true // `input` used as a value
		}
	}
	return false
}

func rootIsInput(t *ast.Term) bool {
	switch v := t.Value.(type) {
	case ast.Var:
		return v == regoInputVar
	case ast.Ref:
		if len(v) == 0 {
			return false
		}
		h, ok := v[0].Value.(ast.Var)
		return ok && h == regoInputVar
	}
	return false
}

func groundString(t *ast.Term) (string, bool) {
	s, ok := t.Value.(ast.String)
	return string(s), ok
}

// addRef classifies one ref rooted at input. A ref that is not rooted at
// input, or that reads input.attestation, input.external or input.collection
// (never input.steps), adds nothing.
func (n *stepsNeed) addRef(ref ast.Ref) {
	if len(ref) == 0 {
		return
	}
	head, ok := ref[0].Value.(ast.Var)
	if !ok || head != regoInputVar {
		return
	}
	if len(ref) == 1 {
		n.all = true // input as a value
		return
	}
	second, ok := groundString(ref[1])
	if !ok {
		n.all = true // input[x]
		return
	}
	if second != regoStepsKey {
		return
	}
	if len(ref) == 2 {
		n.all = true // input.steps as a value
		return
	}
	stepName, ok := groundString(ref[2])
	if !ok {
		n.all = true // input.steps[x]
		return
	}
	s := n.step(stepName)
	if len(ref) == 3 {
		s.whole = true
		return
	}
	typ, ok := groundString(ref[3])
	if !ok {
		s.whole = true // input.steps.<s>[x]
		return
	}
	if typ != stepCollectionsKey {
		s.types[typ] = true // the rest of the ref reads within this type's body
		return
	}
	s.coll.addRead(ref)
}

// addRead records a read of input.steps.<s>.collections... (ref is the whole
// ref). The index may be a number or a variable; a string index reads nothing
// a list has.
func (c *collectionsNeed) addRead(ref ast.Ref) {
	c.used = true
	if len(ref) <= 5 {
		c.whole = true // the list, or an entry, used as a value
		return
	}
	if _, isStr := ref[4].Value.(ast.String); isStr {
		c.whole = true
		return
	}
	field, ok := groundString(ref[5])
	if !ok {
		c.whole = true
		return
	}
	if field != regoAttestationsKey {
		c.fields[field] = true
		return
	}
	if len(ref) == 6 {
		c.attsWhole = true
		return
	}
	attType, ok := groundString(ref[6])
	if !ok {
		c.attsWhole = true
		return
	}
	c.atts[attType] = true
}

// walkRefTerms visits a ref's index terms (not its head).
func (n *stepsNeed) walkRefTerms(ref ast.Ref) {
	for _, sub := range ref[1:] {
		if v, isVar := sub.Value.(ast.Var); isVar {
			// An index variable holds nothing to read, except the bare
			// `input` itself: blocked[input] looks up the whole input.
			if v == regoInputVar {
				n.all = true
			}
			continue
		}
		n.walk(sub)
	}
}

// addEntryRead records a read through a variable bound to a collections
// entry: ref is v.<field>..., so ref[1] is the entry field.
func (c *collectionsNeed) addEntryRead(ref ast.Ref) {
	c.used = true
	field, ok := groundString(ref[1])
	if !ok {
		c.whole = true
		return
	}
	if field != regoAttestationsKey {
		c.fields[field] = true
		return
	}
	if len(ref) == 2 {
		c.attsWhole = true
		return
	}
	attType, ok := groundString(ref[2])
	if !ok {
		c.attsWhole = true
		return
	}
	c.atts[attType] = true
}

const memberCall = "internal.member_2"

// findEntryAliases finds, in one rule, each variable that is bound exactly
// once to input.steps.<s>.collections[<index>] (by `v := ref`, `v = ref` or
// `some v in input.steps.<s>.collections`) and appears nowhere else except as
// the head of a ref whose next term is a string literal. Only such a variable
// is an alias: any other appearance (passed to a function, compared, indexed
// by a variable, bound a second time, reused in a nested scope) means the
// entry escapes, and the binding is read as a whole-collections use.
func findEntryAliases(rule *ast.Rule, globals map[ast.Var]bool) (heads map[ast.Var]string, rhs map[*ast.Term]string) {
	candidates := entryBindings(rule)
	if len(candidates) == 0 {
		return nil, nil
	}
	heads, rhs = map[ast.Var]string{}, map[*ast.Term]string{}
	for v, b := range candidates {
		// A name a rule or import defines is not a fresh local: the binding
		// may compare against it instead of declaring it.
		if b.term == nil || globals[v] {
			continue
		}
		occurrences, headUses := countVarUses(rule, v)
		// One occurrence is the binding's left-hand side; every other must be
		// the head of a literal-field ref.
		if occurrences == 1+headUses {
			heads[v] = b.step
			rhs[b.term] = b.step
		}
	}
	return heads, rhs
}

// entryBinding is one candidate alias: the step whose collections entry the
// variable is bound to, and the right-hand side term of the binding. A nil
// term marks a variable bound more than once, never an alias.
type entryBinding struct {
	step string
	term *ast.Term
}

// entryBindings finds the `v := ref`, `v = ref` and `some v in ref` bindings of
// a collections entry in rule.
func entryBindings(rule *ast.Rule) map[ast.Var]entryBinding {
	candidates := map[ast.Var]entryBinding{}
	ast.NewGenericVisitor(func(node interface{}) bool {
		expr, ok := node.(*ast.Expr)
		if !ok {
			return false
		}
		v, ref, rhsTerm, isMember, ok := bindingParts(expr)
		if !ok {
			return false
		}
		stepName, ok := entryRefStep(ref, isMember)
		if !ok {
			return false
		}
		if _, dup := candidates[v]; dup {
			candidates[v] = entryBinding{}
		} else {
			candidates[v] = entryBinding{step: stepName, term: rhsTerm}
		}
		return false
	}).Walk(rule)
	return candidates
}

// bindingParts takes apart `v := ref`, `v = ref` and `some v in ref`.
func bindingParts(expr *ast.Expr) (v ast.Var, ref ast.Ref, rhsTerm *ast.Term, isMember, ok bool) {
	if len(expr.With) > 0 {
		return "", nil, nil, false, false
	}
	terms, isCall := expr.Terms.([]*ast.Term)
	if !isCall || len(terms) != 3 {
		return "", nil, nil, false, false
	}
	isMember = terms[0].String() == memberCall
	// `:=` and `some v in` declare a local. `=` is unification and, for a name
	// a rule defines, a comparison, so it is never read as a binding.
	if !expr.IsAssignment() && !isMember {
		return "", nil, nil, false, false
	}
	v, isVar := terms[1].Value.(ast.Var)
	if !isVar || v.IsWildcard() || v.IsGenerated() {
		return "", nil, nil, false, false
	}
	ref, isRef := terms[2].Value.(ast.Ref)
	if !isRef {
		return "", nil, nil, false, false
	}
	return v, ref, terms[2], isMember, true
}

// countVarUses counts every appearance of v in rule, and how many of them are
// the head of a ref whose next term is a string literal.
func countVarUses(rule *ast.Rule, v ast.Var) (occurrences, headUses int) {
	ast.NewGenericVisitor(func(node interface{}) bool {
		t, ok := node.(*ast.Term)
		if !ok {
			return false
		}
		switch tv := t.Value.(type) {
		case ast.Var:
			if tv == v {
				occurrences++
			}
		case ast.Ref:
			if head, isVar := tv[0].Value.(ast.Var); isVar && head == v && len(tv) > 1 {
				if _, lit := groundString(tv[1]); lit {
					headUses++
				}
			}
		}
		return false
	}).Walk(rule)
	return occurrences, headUses
}

// entryRefStep matches input.steps.<s>.collections[<index>] (an entry), or,
// for `some v in ...`, input.steps.<s>.collections itself.
func entryRefStep(ref ast.Ref, list bool) (string, bool) {
	want := 5
	if list {
		want = 4
	}
	if len(ref) != want {
		return "", false
	}
	if h, ok := ref[0].Value.(ast.Var); !ok || h != regoInputVar {
		return "", false
	}
	if second, ok := groundString(ref[1]); !ok || second != regoStepsKey {
		return "", false
	}
	stepName, ok := groundString(ref[2])
	if !ok {
		return "", false
	}
	if coll, ok := groundString(ref[3]); !ok || coll != stepCollectionsKey {
		return "", false
	}
	if !list {
		if _, isStr := ref[4].Value.(ast.String); isStr {
			return "", false
		}
	}
	return stepName, true
}

// moduleGlobalNames is every name the module's rules and imports define; a
// variable of the same name in a rule body may refer to one of them.
func moduleGlobalNames(mod *ast.Module) map[ast.Var]bool {
	names := map[ast.Var]bool{}
	for _, rule := range mod.Rules {
		names[rule.Head.Name] = true
		if len(rule.Head.Reference) > 0 {
			if v, ok := rule.Head.Reference[0].Value.(ast.Var); ok {
				names[v] = true
			}
		}
	}
	for _, imp := range mod.Imports {
		names[imp.Name()] = true
	}
	return names
}
