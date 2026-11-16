package regoc

import (
	"encoding/json"
	"fmt"
	"strconv"
	"unicode/utf8"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/ir"
	"github.com/open-policy-agent/opa/v1/topdown"
)

// wrap turns a Node into a runtime value: scalars become ast values at once
// (no sibling is touched), composites stay lazy.
func wrap(n Node) val {
	switch n.Kind() {
	case KindObject, KindArray:
		return &nodeVal{n}
	}
	sc, _ := n.Scalar()
	return scalarAST(sc)
}

func scalarAST(sc any) ast.Value {
	switch x := sc.(type) {
	case nil:
		return ast.Null{}
	case bool:
		return ast.Boolean(x)
	case string:
		return ast.String(x)
	case json.Number:
		return ast.Number(x)
	}
	panic(fmt.Sprintf("regoc: scalar %T", sc))
}

// toAST converts a runtime value to a plain ast.Value, materializing a lazy
// composite (only the subtree the policy actually used).
func (r *run) toAST(v val) ast.Value {
	switch x := v.(type) {
	case nil:
		return nil
	case *nodeVal:
		av, err := ast.InterfaceToValue(x.n.Materialize())
		if err != nil {
			panic(fmt.Sprintf("regoc: materialize: %v", err))
		}
		return av
	case *mArray:
		return ast.NewArray(x.ts...)
	case *mSet:
		return x.asSet()
	case ast.Value:
		return x
	}
	panic(fmt.Sprintf("regoc: value %T", v))
}

func isArray(v val) bool {
	switch x := v.(type) {
	case *nodeVal:
		return x.n.Kind() == KindArray
	case *mArray, *ast.Array:
		return true
	}
	return false
}

func isObject(v val) bool {
	switch x := v.(type) {
	case *nodeVal:
		return x.n.Kind() == KindObject
	case ast.Object:
		return true
	}
	return false
}

func (r *run) equal(a, b val) bool {
	return ast.Compare(r.toAST(a), r.toAST(b)) == 0
}

func keyString(k val) (string, bool) {
	s, ok := k.(ast.String)
	return string(s), ok
}

func smallInt(k val) (int, bool) {
	n, ok := k.(ast.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.Atoi(string(n))
	if err != nil {
		// 1.0 or 1e0 style spellings are integers too
		fl, ok := n.Int()
		if !ok {
			return 0, false
		}
		return fl, true
	}
	return i, true
}

// dot implements DotStmt: source[key], undefined (nil) when absent or when the
// source is a scalar.
func (r *run) dot(src, key val) val { //nolint:gocognit,gocyclo // one case per runtime value kind
	if src == nil || key == nil {
		return nil
	}
	switch x := src.(type) {
	case *nodeVal:
		switch x.n.Kind() {
		case KindObject:
			ks, ok := keyString(key)
			if !ok {
				return nil
			}
			c, ok := x.n.Get(ks)
			if !ok {
				return nil
			}
			return wrap(c)
		case KindArray:
			i, ok := smallInt(key)
			if !ok || i < 0 || i >= x.n.Len() {
				return nil
			}
			return wrap(x.n.At(i))
		}
		return nil
	case *mArray:
		i, ok := smallInt(key)
		if !ok || i < 0 || i >= len(x.ts) {
			return nil
		}
		return x.ts[i].Value
	case *ast.Array:
		i, ok := smallInt(key)
		if !ok || i < 0 || i >= x.Len() {
			return nil
		}
		return x.Elem(i).Value
	case ast.Object:
		if t := x.Get(ast.NewTerm(r.toAST(key))); t != nil {
			return t.Value
		}
		return nil
	case ast.Set:
		kt := ast.NewTerm(r.toAST(key))
		if x.Contains(kt) {
			return kt.Value
		}
		return nil
	case *mSet:
		kv := r.toAST(key)
		if x.contains(kv) {
			return kv
		}
		return nil
	}
	return nil
}

func (r *run) length(v val) (int, bool) {
	switch x := v.(type) {
	case *nodeVal:
		return x.n.Len(), true
	case *mArray:
		return len(x.ts), true
	case *ast.Array:
		return x.Len(), true
	case ast.Object:
		return x.Len(), true
	case ast.Set:
		return x.Len(), true
	case *mSet:
		return x.Len(), true
	case ast.String:
		return utf8.RuneCountInString(string(x)), true
	}
	return 0, false
}

func (r *run) scan(f []val, s *ir.ScanStmt) (int, error) { //nolint:gocognit,gocyclo // one case per runtime value kind
	src := f[s.Source]
	step := func(k, v val) (stop bool, c int, err error) {
		f[s.Key], f[s.Value] = k, v
		c, err = r.block(f, s.Block)
		if err != nil {
			return true, 0, err
		}
		switch {
		case c == ctlReturn:
			return true, c, nil
		case c <= 0: // done or br 0: next element
			return false, 0, nil
		case c == 1: // leave the scan, continue after it
			return true, ctlDone, nil
		default:
			return true, c - 2, nil
		}
	}
	var stop bool
	var c int
	var err error
	switch x := src.(type) {
	case nil:
		return undef, nil
	case *nodeVal:
		switch x.n.Kind() {
		case KindObject:
			x.n.Keys(func(k string) bool {
				child, _ := x.n.Get(k)
				stop, c, err = step(ast.String(k), wrap(child))
				return !stop
			})
		case KindArray:
			for i := 0; i < x.n.Len() && !stop; i++ {
				stop, c, err = step(ast.Number(strconv.Itoa(i)), wrap(x.n.At(i)))
			}
		}
	case *mArray:
		for i := 0; i < len(x.ts) && !stop; i++ {
			stop, c, err = step(ast.Number(strconv.Itoa(i)), x.ts[i].Value)
		}
	case *ast.Array:
		for i := 0; i < x.Len() && !stop; i++ {
			stop, c, err = step(ast.Number(strconv.Itoa(i)), x.Elem(i).Value)
		}
	case ast.Object:
		_ = x.Iter(func(k, v *ast.Term) error {
			stop, c, err = step(k.Value, v.Value)
			if stop {
				return errStop
			}
			return nil
		})
	case *mSet:
		stop, c, err = r.scanSet(f, s, x, step)
	case ast.Set:
		stop, c, err = r.scanSet(f, s, x, step)
	default:
		// scalar: the block never executes
	}
	if err != nil {
		return 0, err
	}
	if stop {
		return c, nil
	}
	return ctlDone, nil
}

// scanSet scans a set's elements, over the candidates of a recognized join when
// there is one and the whole set otherwise.
func (r *run) scanSet(f []val, s *ir.ScanStmt, set termSet, step func(k, v val) (bool, int, error)) (stop bool, c int, err error) {
	if jp := r.p.joinFor(s); jp != nil {
		var handled bool
		handled, stop, c, err = r.scanJoin(f, jp, set, step)
		if handled || err != nil {
			return stop, c, err
		}
	}
	_ = set.Iter(func(t *ast.Term) error {
		stop, c, err = step(t.Value, t.Value)
		if stop {
			return errStop
		}
		return nil
	})
	return stop, c, err
}

var errStop = fmt.Errorf("stop")

// call implements CallStmt for planned functions and builtins.
func (r *run) call(f []val, s *ir.CallStmt) (int, error) {
	args := make([]val, len(s.Args))
	for i, a := range s.Args {
		args[i] = r.opnd(f, a)
	}
	if g, ok := r.p.funcs[s.Func]; ok {
		v, err := r.callFunc(g, args)
		if err != nil {
			return 0, err
		}
		f[s.Result] = v
		return ctlDone, nil
	}
	f[s.Result] = nil
	for _, a := range args {
		if a == nil {
			return ctlDone, nil // an undefined operand makes the call undefined
		}
	}
	v, err := r.builtin(s, args)
	if err != nil {
		return 0, err
	}
	f[s.Result] = v
	return ctlDone, nil
}

func (r *run) callFunc(g *fn, args []val) (val, error) {
	if g.rule {
		if c, ok := r.cache[g]; ok && c.done {
			return c.v, nil
		}
	}
	r.depth++
	defer func() { r.depth-- }()
	if r.depth > 512 {
		return nil, fmt.Errorf("%w: call depth", ErrUnsupportedAtRuntime)
	}
	fr := r.newFrame(g.nlocal)
	for i, p := range g.params {
		if i < len(args) {
			fr[p] = args[i]
		}
	}
	retired, err := r.blocks(fr, g.blocks)
	if err != nil {
		return nil, err
	}
	var out val
	if retired {
		out = r.retv
		r.retv = nil
	}
	if g.rule {
		r.cache[g] = cacheEntry{v: out, done: true}
	}
	return out, nil
}

var _ = topdown.ConflictErr
