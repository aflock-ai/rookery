package regoc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/bundle"
	"github.com/open-policy-agent/opa/v1/compile"
	"github.com/open-policy-agent/opa/v1/ir"
	"github.com/open-policy-agent/opa/v1/topdown"
)

// ErrUnsupported means the policy set is outside the subset this package
// interprets. It is a routing answer ("use topdown"), never a verdict.
var ErrUnsupported = errors.New("regoc: unsupported")

// Module is one Rego source file.
type Module struct {
	Name   string
	Source string
	// Parsed, when set, is used instead of Source (a copy is compiled, so the
	// caller's module is never mutated). The verifier's strict missing-field
	// probe (regostrict.go) hands over modules it already built this way.
	Parsed *ast.Module
}

// Entrypoint is one rule path to evaluate, e.g. package a.b rule deny.
type Entrypoint struct {
	Package string // dotted, without "data.", e.g. "adobe.sekhmetws.push"
	Rule    string // e.g. "deny"
}

// unsafe lists builtins the verifier's rego.go removes from the compile
// capabilities or marks UnsafeBuiltins (rego.go:41-47, :197-205).
var unsafe = []string{
	"http.send", "opa.runtime", "net.lookup_ip_addr",
	"net.cidr_contains", "net.cidr_intersects", "net.cidr_merge", "net.cidr_expand",
}

// RestrictedCapabilities is restrictedCapabilities() (rego.go:51) minus the
// UnsafeBuiltins the verifier adds at query time. topdown reports those as a
// compile error; here they are simply undefined, so Compile fails and the
// router sends the policy to topdown, which produces that same error.
func RestrictedCapabilities() *ast.Capabilities {
	caps := ast.CapabilitiesForThisVersion()
	drop := map[string]bool{}
	for _, u := range unsafe {
		drop[u] = true
	}
	kept := caps.Builtins[:0:0]
	for _, b := range caps.Builtins {
		if !drop[b.Name] {
			kept = append(kept, b)
		}
	}
	caps.Builtins = kept
	return caps
}

var safeSegment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Program is a compiled policy set: decoded IR plus resolved tables. It is
// immutable after Compile and safe for concurrent Eval.
type Program struct {
	pol     *ir.Policy
	strs    []ast.Value
	files   []string
	funcs   map[string]*fn
	entries []*entry
	bis     map[string]topdown.BuiltinFunc
	// Unsupported is non-empty when the static walk found something this
	// interpreter does not implement. Eval refuses such a program.
	unsupported string
	// joinPats caches the self-join recognizer per ScanStmt (join.go).
	joinPats sync.Map
}

type fn struct {
	idx    int
	name   string
	params []ir.Local
	ret    ir.Local
	blocks []*ir.Block
	nlocal int
	// rule is true for a function whose only parameters are input and data:
	// a rule, whose value is constant within one evaluation.
	rule bool
}

type entry struct {
	ep     Entrypoint
	blocks []*ir.Block
	nlocal int
}

// Compile compiles modules (Rego v0 syntax, as the verifier parses them) to a
// Program for the given entrypoints. caps is typically RestrictedCapabilities().
func Compile(ctx context.Context, mods []Module, eps []Entrypoint, caps *ast.Capabilities) (*Program, error) {
	if len(eps) == 0 {
		return nil, fmt.Errorf("%w: no entrypoint", ErrUnsupported)
	}
	if caps == nil {
		caps = RestrictedCapabilities()
	}
	b := &bundle.Bundle{Manifest: bundle.Manifest{Roots: &[]string{""}}}
	for _, m := range mods {
		var parsed *ast.Module
		if m.Parsed != nil {
			parsed = m.Parsed.Copy()
		} else {
			var err error
			parsed, err = ast.ParseModuleWithOpts(m.Name, m.Source, ast.ParserOptions{RegoVersion: ast.RegoV0, Capabilities: caps})
			if err != nil {
				return nil, fmt.Errorf("%w: parse %s: %v", ErrUnsupported, m.Name, err)
			}
		}
		mf := bundle.ModuleFile{URL: m.Name, Path: m.Name, Parsed: parsed}
		if m.Parsed == nil {
			// A nil Raw makes the bundle format the AST; an empty non-nil one
			// is parsed as source and fails with "empty module".
			mf.Raw = []byte(m.Source)
		}
		b.Modules = append(b.Modules, mf)
	}
	paths := make([]string, 0, len(eps))
	for _, ep := range eps {
		segs := strings.Split(ep.Package, ".")
		for _, s := range append(segs, ep.Rule) {
			if !safeSegment.MatchString(s) {
				return nil, fmt.Errorf("%w: entrypoint segment %q", ErrUnsupported, s)
			}
		}
		paths = append(paths, strings.Join(segs, "/")+"/"+ep.Rule)
	}
	c := compile.New().
		WithTarget(compile.TargetPlan).
		WithBundle(b).
		WithEntrypoints(paths...).
		WithCapabilities(caps).
		WithRegoVersion(ast.RegoV0)
	if err := c.Build(ctx); err != nil {
		return nil, fmt.Errorf("%w: compile: %v", ErrUnsupported, err)
	}
	if len(c.Bundle().PlanModules) != 1 {
		return nil, fmt.Errorf("%w: expected one plan module, got %d", ErrUnsupported, len(c.Bundle().PlanModules))
	}
	var pol ir.Policy
	if err := json.Unmarshal(c.Bundle().PlanModules[0].Raw, &pol); err != nil {
		return nil, fmt.Errorf("%w: decode plan: %v", ErrUnsupported, err)
	}
	return load(&pol, eps)
}

func load(pol *ir.Policy, eps []Entrypoint) (*Program, error) {
	p := &Program{pol: pol, funcs: map[string]*fn{}, bis: map[string]topdown.BuiltinFunc{}}
	if pol.Static != nil {
		for _, s := range pol.Static.Strings {
			p.strs = append(p.strs, ast.String(s.Value))
		}
		for _, f := range pol.Static.Files {
			p.files = append(p.files, f.Value)
		}
		for _, bf := range pol.Static.BuiltinFuncs {
			if f := topdown.GetBuiltin(bf.Name); f != nil {
				p.bis[bf.Name] = f
			}
		}
	}
	if pol.Funcs != nil {
		for i, f := range pol.Funcs.Funcs {
			g := &fn{idx: i, name: f.Name, params: f.Params, ret: f.Return, blocks: f.Blocks}
			g.nlocal = maxLocal(f.Blocks, append([]ir.Local{f.Return}, f.Params...))
			g.rule = len(f.Params) == 2
			p.funcs[f.Name] = g
		}
	}
	byName := map[string]*ir.Plan{}
	if pol.Plans != nil {
		for _, pl := range pol.Plans.Plans {
			byName[pl.Name] = pl
		}
	}
	for _, ep := range eps {
		name := strings.ReplaceAll(ep.Package, ".", "/") + "/" + ep.Rule
		pl, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("%w: plan %s missing", ErrUnsupported, name)
		}
		p.entries = append(p.entries, &entry{ep: ep, blocks: pl.Blocks, nlocal: maxLocal(pl.Blocks, nil)})
	}
	p.unsupported = p.check()
	return p, nil
}

// Supports reports whether the interpreter implements everything the plan
// uses. false means "route to topdown".
func (p *Program) Supports() bool { return p.unsupported == "" }

// Why names the first unsupported construct, for logs and tests.
func (p *Program) Why() string { return p.unsupported }

// Builtins returns the sorted names of the builtins the plan calls.
func (p *Program) Builtins() []string {
	seen := map[string]bool{}
	visit := func(s ir.Stmt) {
		if c, ok := s.(*ir.CallStmt); ok {
			if _, planned := p.funcs[c.Func]; !planned {
				seen[c.Func] = true
			}
		}
	}
	for _, f := range p.funcs {
		walk(f.blocks, visit)
	}
	for _, e := range p.entries {
		walk(e.blocks, visit)
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
