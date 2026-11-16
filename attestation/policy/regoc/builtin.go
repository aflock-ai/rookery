package regoc

import (
	"fmt"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/ir"
	"github.com/open-policy-agent/opa/v1/topdown"
)

// builtin calls an OPA builtin on materialized operands. A builtin error is
// not a hard error: like topdown it makes the call undefined and is recorded;
// under Strict the first one fails the whole evaluation at the end
// (topdown query.go: e.builtinErrors.errs[0]).
func (r *run) builtin(s *ir.CallStmt, args []val) (val, error) {
	if v, ok := r.fastBuiltin(s.Func, args); ok {
		return v, nil
	}
	f := r.p.bis[s.Func]
	ops := make([]*ast.Term, len(args))
	for i, a := range args {
		ops[i] = ast.NewTerm(r.toAST(a))
	}
	bctx := r.bctx
	bctx.Location = r.loc(s.Location)
	var out ast.Value
	err := f(bctx, ops, func(t *ast.Term) error {
		if out == nil {
			out = t.Value
		}
		return nil
	})
	if err != nil {
		if r.ctx.Err() != nil {
			return nil, r.ctx.Err()
		}
		if _, halt := err.(topdown.Halt); halt {
			return nil, err
		}
		// Non-strict: the call is simply undefined, as in topdown without
		// StrictBuiltinErrors. Strict records the first error for Eval to return.
		if r.strict && r.firstErr == nil {
			r.firstErr = err
		}
		return nil, nil
	}
	if out == nil {
		return nil, nil
	}
	return out, nil
}

// fastBuiltin answers the calls that would otherwise materialize a whole
// object just to read one member. It must agree with the real builtin on every
// input it accepts and decline (ok=false) on everything else, so errors still
// come from OPA's own implementation.
func (r *run) fastBuiltin(name string, args []val) (val, bool) {
	// Type predicates read the node's kind; building the AST of a whole
	// evidence object to learn that it is an object is the cost to avoid.
	if k, isPred := predicateKind[name]; isPred {
		if nv, ok := args[0].(*nodeVal); ok {
			return ast.Boolean(nv.n.Kind() == k), true
		}
		return nil, false
	}
	switch name {
	case "regex.match":
		return fastRegexMatch(args)
	case "object.get":
		if len(args) != 3 {
			return nil, false
		}
		nv, ok := args[0].(*nodeVal)
		if !ok || nv.n.Kind() != KindObject {
			return nil, false
		}
		ks, ok := keyString(args[1])
		if !ok {
			return nil, false
		}
		if c, found := nv.n.Get(ks); found {
			return wrap(c), true
		}
		return args[2], true
	case "count":
		if nv, ok := args[0].(*nodeVal); ok {
			return ast.Number(fmt.Sprint(nv.n.Len())), true
		}
	}
	return nil, false
}

//nolint:goconst // the builtin names are the check.go allow-list keys
var predicateKind = map[string]Kind{
	"is_object": KindObject, "is_array": KindArray, "is_string": KindString,
	"is_number": KindNumber, "is_boolean": KindBool, "is_null": KindNull,
}

// fastRegexMatch answers regex.match for the literal pattern shapes
// literalMatch knows, over two strings; everything else is OPA's.
func fastRegexMatch(args []val) (val, bool) {
	if len(args) != 2 || litOff.Load() {
		return nil, false
	}
	pat, ok1 := args[0].(ast.String)
	str, ok2 := args[1].(ast.String)
	if !ok1 || !ok2 {
		return nil, false
	}
	m, ok := literalMatch(string(pat), string(str))
	if !ok {
		return nil, false
	}
	litHits.Add(1)
	return ast.Boolean(m), true
}
