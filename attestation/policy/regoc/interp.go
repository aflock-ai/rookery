package regoc

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/ir"
	"github.com/open-policy-agent/opa/v1/metrics"
	"github.com/open-policy-agent/opa/v1/topdown"
	"github.com/open-policy-agent/opa/v1/topdown/builtins"
)

// ErrUnsupportedAtRuntime means the interpreter met something it cannot do
// after Supports said yes (an internal bug or an unmodelled corner). The router
// treats it like Supports==false: topdown answers. It is never a verdict.
var ErrUnsupportedAtRuntime = errors.New("regoc: unsupported at runtime")

// val is a runtime value: nil (undefined), an ast.Value, *nodeVal (a lazy
// composite from the evidence), or *mArray (an array under construction).
type val = any

type nodeVal struct{ n Node }
type mArray struct{ ts []*ast.Term }

// Options are per-evaluation inputs.
type Options struct {
	// PredicateType is data.rookery.predicateType (rego.go:regoDataStore).
	PredicateType string
	// Strict is StrictBuiltinErrors(true). The verifier always sets it; false
	// is for tests of the non-strict path.
	Strict bool
}

// Result holds, per entrypoint, the rule value converted as rego.Eval converts
// it (ast.JSON): sets and arrays as []any, objects as map[string]any.
type Result struct {
	Values []any
}

// Eval runs every entrypoint against input. It returns an error wrapping
// ctx.Err() when cancelled, the first builtin error when Strict, a
// *topdown.Error for hard errors (conflicts), or ErrUnsupportedAtRuntime.
func (p *Program) Eval(ctx context.Context, input Node, o Options) (res Result, err error) { //nolint:gocognit // one loop over entrypoints with the error-precedence rule inline
	if !p.Supports() {
		return res, fmt.Errorf("%w: %s", ErrUnsupported, p.unsupported)
	}
	r := &run{p: p, ctx: ctx, strict: o.Strict, cache: map[*fn]cacheEntry{}}
	r.input = wrap(input)
	r.data = ast.NewObject(ast.Item(ast.StringTerm("rookery"), ast.NewTerm(ast.NewObject(
		ast.Item(ast.StringTerm("predicateType"), ast.StringTerm(o.PredicateType))))))
	r.bctx = topdown.BuiltinContext{
		Context: ctx,
		Cancel:  topdown.NewCancel(),
		Metrics: metrics.NoOp(),
		Cache:   builtins.Cache{},
		Seed:    rand.Reader,
		Time:    ast.NumberTerm(json.Number("0")),
		Runtime: ast.NullTerm(),
	}
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("%w: panic: %v", ErrUnsupportedAtRuntime, rec)
		}
	}()
	for _, e := range p.entries {
		r.results = nil
		f := r.newFrame(e.nlocal)
		f[ir.Input], f[ir.Data] = r.input, r.data
		if _, herr := r.blocks(f, e.blocks); herr != nil {
			// topdown (query.go Iter): under StrictBuiltinErrors the first
			// recorded builtin error replaces whatever error ended the run.
			if r.firstErr != nil && r.ctx.Err() == nil {
				return res, r.firstErr
			}
			return res, herr
		}
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if len(r.results) == 0 {
			// undefined: topdown returns an empty result set (deny missing),
			// unless a strict builtin error was recorded on the way (the
			// error wins, query.go Iter).
			if r.firstErr != nil {
				return res, r.firstErr
			}
			return res, ErrUndefinedEntrypoint{Entrypoint: e.ep}
		}
		obj, ok := r.results[0].(ast.Object)
		if !ok {
			return res, fmt.Errorf("%w: result shape %T", ErrUnsupportedAtRuntime, r.results[0])
		}
		v := obj.Get(ast.StringTerm("result"))
		if v == nil {
			if r.firstErr != nil {
				return res, r.firstErr
			}
			return res, ErrUndefinedEntrypoint{Entrypoint: e.ep}
		}
		j, jerr := ast.JSON(v.Value)
		if jerr != nil {
			return res, fmt.Errorf("%w: %v", ErrUnsupportedAtRuntime, jerr)
		}
		res.Values = append(res.Values, j)
	}
	if r.firstErr != nil {
		return res, r.firstErr
	}
	return res, nil
}

// ErrUndefinedEntrypoint means a queried rule was undefined, which makes the
// whole topdown query produce no result (rego.go:"may be missing a 'deny' rule").
type ErrUndefinedEntrypoint struct{ Entrypoint Entrypoint }

func (e ErrUndefinedEntrypoint) Error() string {
	return fmt.Sprintf("regoc: %s.%s is undefined", e.Entrypoint.Package, e.Entrypoint.Rule)
}

type cacheEntry struct {
	v    val
	done bool
}

type run struct {
	p        *Program
	ctx      context.Context
	strict   bool
	input    val
	data     ast.Object
	bctx     topdown.BuiltinContext
	cache    map[*fn]cacheEntry
	results  []val
	firstErr error
	ticks    uint32
	retv     val
	depth    int
	jidx     map[joinKey]*joinIndex
}

func (r *run) newFrame(n int) []val { return make([]val, n) }

// Control codes returned by block execution. A value >= 0 means the block
// ended by jumping to its end with that many further enclosing blocks to end
// as well (undefined == 0, matching wasm br 0). ctlDone is falling off the end,
// ctlReturn a ReturnLocalStmt.
const (
	ctlDone   = -1
	ctlReturn = -2
)

func (r *run) tick() error {
	r.ticks++
	if r.ticks&0xff == 0 {
		return r.ctx.Err()
	}
	return nil
}

// blocks runs a function or plan body: sequential blocks, a return ends it.
func (r *run) blocks(f []val, bs []*ir.Block) (retired bool, err error) {
	for _, b := range bs {
		c, err := r.block(f, b)
		if err != nil {
			return false, err
		}
		if c == ctlReturn {
			return true, nil
		}
	}
	return false, nil
}

func (r *run) block(f []val, b *ir.Block) (int, error) {
	for _, s := range b.Stmts {
		if err := r.tick(); err != nil {
			return 0, err
		}
		c, err := r.stmt(f, s)
		if err != nil {
			return 0, err
		}
		if c != ctlDone {
			return c, nil
		}
	}
	return ctlDone, nil
}

const undef = 0 // br 0: abandon the current block

func (r *run) loc(l ir.Location) *ast.Location {
	file := ""
	if l.File >= 0 && l.File < len(r.p.files) {
		file = r.p.files[l.File]
	}
	return &ast.Location{File: file, Row: l.Row, Col: l.Col}
}

func (r *run) opnd(f []val, o ir.Operand) val {
	// ir's JSON decoder (marshal.go valFactories) yields *Local, *StringIndex
	// and *Bool; hand-built plans use the values. Accept both.
	switch v := o.Value.(type) {
	case *ir.Local:
		return f[*v]
	case ir.Local:
		return f[v]
	case *ir.StringIndex:
		return r.p.strs[*v]
	case ir.StringIndex:
		return r.p.strs[v]
	case *ir.Bool:
		return ast.Boolean(*v)
	case ir.Bool:
		return ast.Boolean(v)
	}
	panic(fmt.Sprintf("regoc: operand %T", o.Value))
}

func (r *run) stmt(f []val, s ir.Stmt) (int, error) { //nolint:gocyclo,gocognit,funlen // a switch over the IR statement set; splitting it per statement only adds indirection
	switch s := s.(type) {
	case *ir.ReturnLocalStmt:
		r.retv = f[s.Source]
		return ctlReturn, nil
	case *ir.ResetLocalStmt:
		f[s.Target] = nil
	case *ir.AssignVarStmt:
		f[s.Target] = r.opnd(f, s.Source)
	case *ir.AssignVarOnceStmt:
		src := r.opnd(f, s.Source)
		if cur := f[s.Target]; cur != nil && src != nil {
			if ast.Compare(r.toAST(cur), r.toAST(src)) != 0 {
				return 0, &topdown.Error{Code: topdown.ConflictErr, Message: "complete rules must not produce multiple outputs", Location: r.loc(s.Location)}
			}
		} else if cur != nil && src == nil {
			return 0, &topdown.Error{Code: topdown.ConflictErr, Message: "complete rules must not produce multiple outputs", Location: r.loc(s.Location)}
		} else {
			f[s.Target] = src
		}
	case *ir.AssignIntStmt:
		f[s.Target] = ast.Number(fmt.Sprint(s.Value))
	case *ir.MakeNullStmt:
		f[s.Target] = ast.Null{}
	case *ir.MakeNumberIntStmt:
		f[s.Target] = ast.Number(fmt.Sprint(s.Value))
	case *ir.MakeNumberRefStmt:
		num, _ := r.p.strs[s.Index].(ast.String)
		f[s.Target] = ast.Number(string(num))
	case *ir.MakeArrayStmt:
		f[s.Target] = &mArray{ts: make([]*ast.Term, 0, s.Capacity)}
	case *ir.MakeObjectStmt:
		f[s.Target] = ast.NewObject()
	case *ir.MakeSetStmt:
		if setOff.Load() {
			f[s.Target] = ast.NewSet()
		} else {
			f[s.Target] = newMSet()
		}
	case *ir.IsDefinedStmt:
		if f[s.Source] == nil {
			return undef, nil
		}
	case *ir.IsUndefinedStmt:
		if f[s.Source] != nil {
			return undef, nil
		}
	case *ir.IsArrayStmt:
		v := r.opnd(f, s.Source)
		if v == nil || !isArray(v) {
			return undef, nil
		}
	case *ir.IsObjectStmt:
		v := r.opnd(f, s.Source)
		if v == nil || !isObject(v) {
			return undef, nil
		}
	case *ir.IsSetStmt:
		v := r.opnd(f, s.Source)
		switch v.(type) {
		case ast.Set, *mSet:
		default:
			return undef, nil
		}
	case *ir.EqualStmt:
		a, b := r.opnd(f, s.A), r.opnd(f, s.B)
		if a == nil || b == nil || !r.equal(a, b) {
			return undef, nil
		}
	case *ir.NotEqualStmt:
		a, b := r.opnd(f, s.A), r.opnd(f, s.B)
		if a == nil || b == nil || r.equal(a, b) {
			return undef, nil
		}
	case *ir.DotStmt:
		v := r.dot(r.opnd(f, s.Source), r.opnd(f, s.Key))
		if v == nil {
			return undef, nil
		}
		f[s.Target] = v
	case *ir.LenStmt:
		n, ok := r.length(r.opnd(f, s.Source))
		if !ok {
			return undef, nil
		}
		f[s.Target] = ast.Number(fmt.Sprint(n))
	case *ir.ArrayAppendStmt:
		a, ok := f[s.Array].(*mArray)
		v := r.opnd(f, s.Value)
		if !ok || v == nil {
			return undef, nil
		}
		a.ts = append(a.ts, ast.NewTerm(r.toAST(v)))
	case *ir.ObjectInsertStmt:
		o, ok := f[s.Object].(ast.Object)
		k, v := r.opnd(f, s.Key), r.opnd(f, s.Value)
		if !ok || k == nil || v == nil {
			return undef, nil
		}
		o.Insert(ast.NewTerm(r.toAST(k)), ast.NewTerm(r.toAST(v)))
	case *ir.ObjectInsertOnceStmt:
		o, ok := f[s.Object].(ast.Object)
		k, v := r.opnd(f, s.Key), r.opnd(f, s.Value)
		if !ok || k == nil || v == nil {
			return undef, nil
		}
		kt := ast.NewTerm(r.toAST(k))
		vv := r.toAST(v)
		if old := o.Get(kt); old != nil && ast.Compare(old.Value, vv) != 0 {
			return 0, &topdown.Error{Code: topdown.ConflictErr, Message: "object keys must be unique", Location: r.loc(s.Location)}
		}
		o.Insert(kt, ast.NewTerm(vv))
	case *ir.SetAddStmt:
		v := r.opnd(f, s.Value)
		if v == nil {
			return undef, nil
		}
		switch set := f[s.Set].(type) {
		case *mSet:
			set.add(ast.NewTerm(r.toAST(v)))
		case ast.Set:
			set.Add(ast.NewTerm(r.toAST(v)))
		default:
			return undef, nil
		}
	case *ir.ResultSetAddStmt:
		r.results = append(r.results, r.toAST(f[s.Value]))
	case *ir.NopStmt:
	case *ir.BreakStmt:
		return int(s.Index), nil
	case *ir.BlockStmt:
		for _, b := range s.Blocks {
			c, err := r.block(f, b)
			if err != nil {
				return 0, err
			}
			if c == ctlReturn {
				return c, nil
			}
			if c >= 1 {
				return c - 1, nil
			}
		}
	case *ir.NotStmt:
		c, err := r.block(f, s.Block)
		if err != nil {
			return 0, err
		}
		switch {
		case c == ctlReturn:
			return c, nil
		case c == ctlDone:
			return undef, nil // body succeeded: the negation fails
		case c >= 1:
			return c - 1, nil
		}
	case *ir.ScanStmt:
		return r.scan(f, s)
	case *ir.CallStmt:
		return r.call(f, s)
	default:
		return 0, fmt.Errorf("%w: statement %T", ErrUnsupportedAtRuntime, s)
	}
	return ctlDone, nil
}
