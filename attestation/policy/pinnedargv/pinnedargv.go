package pinnedargv

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/redact"
	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
)

// PinnedArgvBudget bounds compiling every step of one verdict: callers share
// one context.WithTimeout(ctx, PinnedArgvBudget) across the verdict's steps.
const PinnedArgvBudget = 500 * time.Millisecond

// maxPinnedModuleBytes caps the command-run rego the recogniser reads.
const maxPinnedModuleBytes = 64 << 10

// Why a step keeps its template. None quotes the policy: OPA's own errors echo
// source lines, which may hold an argv element.
var (
	errPinPrecondition = errors.New("not a command-run entry the recogniser reads")
	errPinSyntax       = errors.New("rego the engine would not load")
	errPinReadsCmd     = errors.New("a rule other than the pin and its guard reads cmd")
	errPinCount        = errors.New("not exactly one pin")
	errPinArgv         = errors.New("a pinned argv that cannot be handed over as written")
	errPinConfirm      = errors.New("the engine does not confirm the pin")
)

var (
	cmdTerm                = ast.RefTerm(ast.InputRootDocument, ast.StringTerm("cmd"))
	denyName               = ast.Var("deny")
	regoV1, futureKeywords = ast.MustParseRef("rego.v1"), ast.MustParseRef("future.keywords")
)

// PinnedArgv returns the argv a release step's command-run rego pins, when it
// pins the whole argv in the form docs/design/custom-policy-refusal-remedy.md
// section 3a specifies: exactly one deny rule that fires unless input.cmd
// equals a list of string literals, and no other rule that can tell one
// command from another. The engine then admits that argv as far as cmd goes
// and denies every other, so it is the command the step requires. Any other
// shape, and any doubt, is an error, and the caller keeps its template.
func PinnedArgv(ctx context.Context, step policy.Step) ([]string, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, PinnedArgvBudget)
		defer cancel()
	}
	modules, err := commandRunModules(step)
	if err != nil {
		return nil, err
	}
	argv, probe, isTemplate := cilockTemplatePin(step, modules)
	if !isTemplate {
		argv, probe, err = findPin(modules)
	}
	if err == nil {
		err = handable(argv)
	}
	if err == nil {
		err = compilePin(ctx, modules)
	}
	if err == nil {
		err = confirmPin(ctx, probe, argv)
	}
	if err != nil {
		return nil, err
	}
	return argv, nil
}

// commandRunModules parses the rego of the step's one command-run entry, the
// only entry the engine evaluates against a command-run attestor (rookery
// policy/step.go, legacy aliases included). It parses as the engine does, with
// the root ast package (Rego v0 unless a module imports rego.v1), and refuses
// what reaches cmd under another name: a non-keyword import, with, or data.
func commandRunModules(step policy.Step) ([]*ast.Module, error) {
	var entries []policy.Attestation
	for _, a := range step.Attestations {
		if strings.Contains(a.Type+" "+attestation.LegacyAlternate(a.Type), "/command-run/") {
			entries = append(entries, a)
		}
	}
	switch {
	case len(step.AttestationsFrom) > 0 || len(step.ExternalFrom) > 0:
		return nil, fmt.Errorf("%w: attestationsFrom or externalFrom wraps the input", errPinPrecondition)
	case len(entries) != 1 || entries[0].Type != commandRunV02:
		return nil, fmt.Errorf("%w: %d command-run entries; one %s entry is read", errPinPrecondition, len(entries), commandRunV02)
	case len(entries[0].AiPolicies) > 0 || len(entries[0].RegoPolicies) == 0:
		return nil, fmt.Errorf("%w: an AI policy, or no rego", errPinPrecondition)
	}
	names, size := map[string]bool{}, 0
	modules := make([]*ast.Module, 0, len(entries[0].RegoPolicies))
	for _, p := range entries[0].RegoPolicies {
		if size += len(p.Module); names[p.Name] || size > maxPinnedModuleBytes {
			return nil, fmt.Errorf("%w: two modules share a name, or the rego is over %d bytes", errPinPrecondition, maxPinnedModuleBytes)
		}
		names[p.Name] = true
		m, err := ast.ParseModule(p.Name, string(p.Module))
		if err != nil || m == nil {
			return nil, fmt.Errorf("%w: a module does not parse", errPinSyntax)
		}
		if escapes(m) {
			return nil, fmt.Errorf("%w: an import, a with modifier or a reference to data", errPinPrecondition)
		}
		modules = append(modules, m)
	}
	return modules, nil
}

func escapes(m *ast.Module) bool {
	found := false
	for _, imp := range m.Imports {
		ref, ok := imp.Path.Value.(ast.Ref)
		found = found || !ok || imp.Alias != "" || !(ref.Equal(regoV1) || (ref.HasPrefix(futureKeywords) && len(ref) <= 3))
	}
	for _, rule := range m.Rules {
		ast.NewGenericVisitor(func(x any) bool {
			switch n := x.(type) {
			case *ast.Expr:
				found = found || len(n.With) > 0
			case ast.Var:
				found = found || n.Equal(ast.DefaultRootDocument.Value)
			}
			return found
		}).Walk(rule)
	}
	return found
}

// findPin applies the grammar of section 3a.3 per package, since OPA merges a
// package across modules, and requires exactly one PIN across the entry. It
// refuses nested packages: a rule in package p can define data.p.child.k, the
// document a rule of package p.child reads as k, so per-package counts would
// miss the second definition.
func findPin(modules []*ast.Module) ([]string, []*ast.Module, error) {
	byPackage := map[string][]*ast.Module{}
	var order []string
	for _, m := range modules {
		key := m.Package.Path.String()
		if byPackage[key] == nil {
			for _, o := range modules {
				if path := o.Package.Path; len(path) != len(m.Package.Path) && (path.HasPrefix(m.Package.Path) || m.Package.Path.HasPrefix(path)) {
					return nil, nil, fmt.Errorf("%w: one package nests inside another", errPinPrecondition)
				}
			}
			order = append(order, key)
		}
		byPackage[key] = append(byPackage[key], m)
	}
	var pins [][]string
	var probe []*ast.Module
	for _, key := range order {
		p, err := newPinPackage(byPackage[key])
		if err != nil {
			return nil, nil, err
		}
		if p == nil {
			return nil, nil, fmt.Errorf("%w: missing pin package", errPinPrecondition)
		}
		if err := p.classify(&pins); err != nil {
			return nil, nil, err
		}
		probe = append(probe, p.probeModules(byPackage[key])...)
	}
	if len(pins) != 1 {
		return nil, nil, fmt.Errorf("%w: %d", errPinCount, len(pins))
	}
	return pins[0], probe, nil
}

// pinPackage is one package's rules: defs counts each name's definitions,
// lists holds K (a one-definition constant list of string literals) and guards
// holds G (a one-definition rule whose body is exactly is_array(input.cmd)).
type pinPackage struct {
	pinned *ast.Rule
	rules  []*ast.Rule
	defs   map[ast.Var]int
	lists  map[ast.Var][]string
	guards map[ast.Var]bool
}

func newPinPackage(modules []*ast.Module) (*pinPackage, error) {
	p := &pinPackage{defs: map[ast.Var]int{}, lists: map[ast.Var][]string{}, guards: map[ast.Var]bool{}}
	for _, m := range modules {
		for _, rule := range m.Rules {
			if shadows(ruleName(rule)) {
				return nil, fmt.Errorf("%w: a rule is named like input, data or a builtin", errPinPrecondition)
			}
			p.defs[ruleName(rule)]++
			p.rules = append(p.rules, rule)
		}
	}
	if p.defs[denyName] == 0 {
		return nil, fmt.Errorf("%w: a package with no deny rule fails every input", errPinPrecondition)
	}
	for _, r := range p.rules {
		if name := ruleName(r); p.defs[name] == 1 && constantRule(r) {
			if list, ok := stringList(r.Head.Value); ok && isTrue(r.Body[0]) {
				p.lists[name] = list
			}
			if r.Head.Value.Equal(ast.BooleanTerm(true)) && isArrayOfCmd(r.Body[0]) {
				p.guards[name] = true
			}
		}
	}
	return p, nil
}

// constantRule has the shape of K and of G: one name, a single value, no
// arguments, default or else, and a body of one positive expression.
func constantRule(r *ast.Rule) bool {
	h := r.Head
	return len(h.Ref()) == 1 && h.RuleKind() == ast.SingleValue && len(h.Args) == 0 && !r.Default &&
		r.Else == nil && h.Value != nil && len(r.Body) == 1 && !r.Body[0].Negated
}

// classify finds the PINs and refuses every other rule, G aside, that reads
// cmd. A CMD-GUARD sees only whether cmd is a list, so it is OTHER here.
func (p *pinPackage) classify(pins *[][]string) error {
	for _, r := range p.rules {
		name, h := ruleName(r), r.Head
		switch {
		case name.Equal(denyName):
			if len(h.Ref()) != 1 || h.RuleKind() != ast.MultiValue || h.Key == nil || len(h.Args) > 0 || r.Default {
				return fmt.Errorf("%w: deny must be a partial set rule with no arguments", errPinPrecondition)
			}
			if argv, ok := p.pin(r); ok {
				*pins = append(*pins, argv)
				p.pinned = r
			} else if p.readsCmd(r) {
				return fmt.Errorf("%w: a deny rule outside the pin form", errPinReadsCmd)
			}
		case !p.guards[name] && p.readsCmd(r):
			return fmt.Errorf("%w: rule %s", errPinReadsCmd, name)
		}
	}
	return nil
}

// readsCmd reports a term, outside the cmd-shape conjuncts, that reads cmd: a
// ref into input.cmd or into input under a non-literal key, the bare input, or
// a var named like G or deny (a shadowing local too: over-counting only
// refuses more). One level is enough, since every other rule that reads cmd is
// refused on its own.
func (p *pinPackage) readsCmd(rule *ast.Rule) bool {
	w := &cmdReader{p: p}
	for r := rule; r != nil && !w.reads; r = r.Else {
		for _, t := range append(append([]*ast.Term{r.Head.Key, r.Head.Value}, r.Head.Ref()[1:]...), r.Head.Args...) {
			if t != nil {
				w.walk(t)
			}
		}
		for _, e := range r.Body {
			if !p.cmdShape(e) {
				w.walk(e)
			}
		}
	}
	return w.reads
}

type cmdReader struct {
	p     *pinPackage
	reads bool
}

func (w *cmdReader) walk(x any) { ast.NewGenericVisitor(w.visit).Walk(x) }

func (w *cmdReader) visit(node any) bool {
	switch n := node.(type) {
	case ast.Ref:
		if !n[0].Equal(ast.InputRootDocument) {
			return w.reads
		}
		key, ok := ast.String(""), false
		if len(n) > 1 {
			key, ok = n[1].Value.(ast.String)
		}
		w.reads = w.reads || !ok || key == "cmd"
		for _, t := range n[1:] {
			w.walk(t)
		}
		return true
	case ast.Var:
		w.reads = w.reads || w.p.guards[n] || n.Equal(denyName) || n.Equal(ast.InputRootDocument.Value)
	}
	return w.reads
}

// probeModules copies the package's modules keeping the PIN and every rule
// whose value depends on nothing but whether cmd is a list: no term, outside
// the cmd-shape conjuncts, reads input or a rule that does. On real evidence,
// where cmd is a list, such a rule answers as it does on the probe input
// {"cmd": X}, so a deny it yields there denies X too. The rules left out read
// fields the probe input lacks (section 3a.5); a guard like not readable_exit
// would fire on it and refuse a sound match.
func (p *pinPackage) probeModules(modules []*ast.Module) []*ast.Module {
	other := map[ast.Var]bool{}
	for changed := true; changed; {
		changed = false
		for _, r := range p.rules {
			if name := ruleName(r); !name.Equal(denyName) && !other[name] && p.readsInput(r, other) {
				other[name], changed = true, true
			}
		}
	}
	out := make([]*ast.Module, 0, len(modules))
	for _, m := range modules {
		c := m.Copy()
		kept := c.Rules[:0]
		for i, r := range m.Rules {
			if r == p.pinned || !other[ruleName(r)] && !p.readsInput(r, other) {
				kept = append(kept, c.Rules[i])
			}
		}
		c.Rules = kept
		out = append(out, c)
	}
	return out
}

// readsInput reports a term, outside the cmd-shape conjuncts, that is input
// or names a rule in other.
func (p *pinPackage) readsInput(rule *ast.Rule, other map[ast.Var]bool) bool {
	found := false
	visit := ast.NewGenericVisitor(func(x any) bool {
		if v, ok := x.(ast.Var); ok {
			found = found || v.Equal(ast.InputRootDocument.Value) || other[v]
		}
		return found
	})
	for r := rule; r != nil && !found; r = r.Else {
		for _, t := range append(append([]*ast.Term{r.Head.Key, r.Head.Value}, r.Head.Ref()[1:]...), r.Head.Args...) {
			if t != nil {
				visit.Walk(t)
			}
		}
		for _, e := range r.Body {
			if !p.cmdShape(e) {
				visit.Walk(e)
			}
		}
	}
	return found
}

// confirmPin is section 3a.5: the probe must admit X and deny X plus one
// element. An error, the budget running out or a wrong answer keeps the
// template.
func confirmPin(ctx context.Context, probe []*ast.Module, argv []string) error {
	denied, err := evalPinProbe(ctx, probe, argv)
	if err != nil || denied {
		return fmt.Errorf("%w: X is denied, or the probe failed", errPinConfirm)
	}
	if denied, err = evalPinProbe(ctx, probe, append(slices.Clone(argv), "")); err != nil || !denied {
		return fmt.Errorf("%w: X plus one element is admitted, or the probe failed", errPinConfirm)
	}
	return nil
}

// evalPinProbe reports whether any package's deny yields a message for
// input {"cmd": cmd}. It is a variable so a test can stand in a probe that
// disagrees, errors or outlasts the budget.
var evalPinProbe = func(ctx context.Context, probe []*ast.Module, cmd []string) (bool, error) {
	elems := make([]any, len(cmd))
	for i, e := range cmd {
		elems[i] = e
	}
	opts := make([]func(*rego.Rego), 0, 4+len(probe))
	opts = append(opts, rego.StrictBuiltinErrors(true), rego.UnsafeBuiltins(rookeryUnsafeBuiltins), rego.Input(map[string]any{"cmd": elems}))
	var query ast.Body
	seen := map[string]bool{}
	for _, m := range probe {
		opts = append(opts, rego.ParsedModule(m))
		if key := m.Package.Path.String(); !seen[key] {
			seen[key] = true
			query = append(query, ast.NewExpr(ast.NewTerm(m.Package.Path.Append(ast.StringTerm("deny")))))
		}
	}
	for _, e := range query {
		rs, err := rego.New(append(slices.Clone(opts), rego.ParsedQuery(ast.NewBody(e)))...).Eval(ctx)
		if err != nil {
			return false, err
		}
		if len(rs) > 0 && len(rs[0].Expressions) > 0 {
			if set, ok := rs[0].Expressions[0].Value.([]any); !ok || len(set) > 0 {
				return true, nil
			}
		}
	}
	return false, nil
}

// cmdShape reports a cmd-shape conjunct: a whole body expression that is
// exactly g, not g, is_array(input.cmd) or not is_array(input.cmd). Its value
// depends only on whether cmd is a list, and every candidate command is one.
func (p *pinPackage) cmdShape(e *ast.Expr) bool {
	if t, ok := e.Terms.(*ast.Term); ok && len(e.With) == 0 {
		v, ok := t.Value.(ast.Var)
		return ok && p.guards[v]
	}
	return isArrayOfCmd(e)
}

// pin reads a PIN: exactly one input.cmd != E (either side), E an inline list
// of string literals or K's name; at most one positive guard; and, for a var
// head key naming no rule, exactly one message assigned to it. The body is
// closed, so the rule fires for every list but E.
func (p *pinPackage) pin(rule *ast.Rule) ([]string, bool) {
	key, keyed := rule.Head.Key.Value.(ast.Var)
	if keyed && p.defs[key] > 0 || !keyed && !isString(rule.Head.Key) {
		return nil, false
	}
	b := pinBody{p: p, key: rule.Head.Key, keyed: keyed}
	for _, e := range rule.Body {
		if !b.add(e) {
			return nil, false
		}
	}
	argv, ok := p.list(b.list)
	if !ok || b.guards > 1 || keyed != (b.message != nil) || keyed && !messageOver(b.message, b.list) {
		return nil, false
	}
	return argv, true
}

// pinBody collects a PIN's conjuncts; add reports whether the body can still
// be one.
type pinBody struct {
	p             *pinPackage
	key           *ast.Term
	keyed         bool
	list, message *ast.Term
	guards        int
}

func (b *pinBody) add(e *ast.Expr) bool {
	l, r, neq := operands(e, ast.NotEqual)
	a, v, assigns := operands(e, ast.Assign)
	if !assigns {
		a, v, assigns = operands(e, ast.Equality)
	}
	switch {
	case e.Negated:
		return false
	case neq && b.list == nil && l.Equal(cmdTerm) != r.Equal(cmdTerm):
		if b.list = r; r.Equal(cmdTerm) {
			b.list = l
		}
	case assigns && b.keyed && b.message == nil && a.Equal(b.key):
		b.message = v
	case b.p.cmdShape(e):
		b.guards++
	default:
		return false
	}
	return true
}

func (p *pinPackage) list(t *ast.Term) ([]string, bool) {
	if t == nil {
		return nil, false
	}
	if v, ok := t.Value.(ast.Var); ok {
		list, ok := p.lists[v]
		return list, ok
	}
	return stringList(t)
}

// messageOver is a string literal, or sprintf of one over items that are
// scalar literals, input.cmd or the pinned list: once the PIN's other
// conjuncts hold, it cannot fail.
func messageOver(t, list *ast.Term) bool {
	if isString(t) {
		return true
	}
	call, ok := t.Value.(ast.Call)
	if !ok || len(call) != 3 || !isOperator(call[0], ast.Sprintf) || !isString(call[1]) {
		return false
	}
	items, ok := call[2].Value.(*ast.Array)
	for i := 0; ok && i < items.Len(); i++ {
		switch item := items.Elem(i); item.Value.(type) {
		case ast.String, ast.Number, ast.Boolean, ast.Null:
		default:
			ok = item.Equal(cmdTerm) || item.Equal(list)
		}
	}
	return ok
}

// handable refuses what reads differently from how it runs, or what cilock
// records differently from how it is written (section 3a.4): an empty
// executable, the edge's control test, format characters (bidi, zero-width),
// U+2028/U+2029, and whatever redact.URLCredentialsInArg, run on cmd before
// signing, changes.
func handable(argv []string) error {
	if len(argv) == 0 || argv[0] == "" {
		return fmt.Errorf("%w: no executable", errPinArgv)
	}
	for i, e := range argv {
		if !utf8.ValidString(e) || redact.URLCredentialsInArg(e) != e || strings.IndexFunc(e, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
		}) >= 0 {
			return fmt.Errorf("%w: element %d", errPinArgv, i)
		}
	}
	return nil
}

// compilePin compiles the entry's modules together under the options
// regoFindings mirrors from the engine, querying every package's deny.
func compilePin(ctx context.Context, modules []*ast.Module) error {
	var query ast.Body
	seen := map[string]bool{}
	opts := make([]func(*rego.Rego), 0, 3+len(modules))
	opts = append(opts, rego.StrictBuiltinErrors(true), rego.UnsafeBuiltins(rookeryUnsafeBuiltins))
	for _, m := range modules {
		opts = append(opts, rego.ParsedModule(m.Copy()))
		if key := m.Package.Path.String(); !seen[key] {
			seen[key] = true
			query = append(query, ast.NewExpr(ast.NewTerm(m.Package.Path.Append(ast.StringTerm("deny")))))
		}
	}
	if _, err := rego.New(append(opts, rego.ParsedQuery(ast.NewBody(query...)))...).PrepareForEval(ctx); err != nil {
		return fmt.Errorf("%w: the modules do not compile together, or the budget ran out", errPinSyntax)
	}
	return nil
}

func ruleName(rule *ast.Rule) ast.Var {
	v, _ := rule.Head.Ref()[0].Value.(ast.Var)
	return v
}

// shadows refuses a rule named input, data, a builtin or a builtin namespace.
// OPA v1.20.1 resolves such a name to the rule: `neq(a, b) { true }` turns
// every != into true, so the engine denies the pinned argv, and a rule named
// input replaces the input document for its package.
func shadows(name ast.Var) bool {
	if name.Equal(ast.InputRootDocument.Value) || name.Equal(ast.DefaultRootDocument.Value) {
		return true
	}
	for builtin := range ast.BuiltinMap {
		if builtin == string(name) || strings.HasPrefix(builtin, string(name)+".") {
			return true
		}
	}
	return false
}

func stringList(t *ast.Term) ([]string, bool) {
	arr, ok := t.Value.(*ast.Array)
	if !ok || arr.Len() == 0 {
		return nil, false
	}
	out := make([]string, 0, arr.Len())
	for i := range arr.Len() {
		s, ok := arr.Elem(i).Value.(ast.String)
		if !ok {
			return nil, false
		}
		out = append(out, string(s))
	}
	return out, true
}

func isTrue(e *ast.Expr) bool {
	t, ok := e.Terms.(*ast.Term)
	return ok && !e.Negated && t.Equal(ast.BooleanTerm(true))
}

func isArrayOfCmd(e *ast.Expr) bool {
	ts, ok := e.Terms.([]*ast.Term)
	return ok && len(e.With) == 0 && len(ts) == 2 && isOperator(ts[0], ast.IsArray) && ts[1].Equal(cmdTerm)
}

func operands(e *ast.Expr, op *ast.Builtin) (*ast.Term, *ast.Term, bool) {
	ts, ok := e.Terms.([]*ast.Term)
	if !ok || len(e.With) > 0 || len(ts) != 3 || !isOperator(ts[0], op) {
		return nil, nil, false
	}
	return ts[1], ts[2], true
}

func isOperator(t *ast.Term, op *ast.Builtin) bool {
	ref, ok := t.Value.(ast.Ref)
	return ok && ref.Equal(op.Ref())
}

func isString(t *ast.Term) bool {
	_, ok := t.Value.(ast.String)
	return ok
}

const (
	commandRunV02 = "https://aflock.ai/attestations/command-run/v0.2"
	commandRunV01 = "https://aflock.ai/attestations/command-run/v0.1"
)

// rookeryUnsafeBuiltins is the set rookery's EvaluateRegoPolicy refuses
// (attestation/policy/rego.go), so a module calling one fails to compile here
// exactly as it fails there.
var rookeryUnsafeBuiltins = map[string]struct{}{
	"http.send": {}, "opa.runtime": {}, "net.lookup_ip_addr": {}, "net.cidr_contains": {},
	"net.cidr_intersects": {}, "net.cidr_merge": {}, "net.cidr_expand": {},
}
