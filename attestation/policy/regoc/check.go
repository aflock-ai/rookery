package regoc

import (
	"fmt"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/ir"
)

// allowedBuiltins is the set of OPA builtins the interpreter will call. Each is
// pure and deterministic. A name is here only when the differential corpus
// (corpus_test.go, TestAllowlistIsCovered) exercises it; add a builtin by
// adding a corpus case first.
var allowedBuiltins = map[string]bool{
	// comparison and arithmetic
	"equal": true, "neq": true, "lt": true, "lte": true, "gt": true, "gte": true,
	"plus": true, "minus": true, "mul": true, "div": true, "rem": true, "abs": true,
	// aggregates
	"count": true, "sum": true, "max": true, "min": true, "sort": true,
	// strings
	"concat": true, "sprintf": true, "startswith": true, "endswith": true, "contains": true,
	"floor": true, "ceil": true, "round": true, "lower": true, "upper": true, "trim_space": true, "split": true, "substring": true,
	"replace": true, "indexof": true, "trim_prefix": true, "trim_suffix": true,
	// regex
	"regex.match": true, "regex.find_all_string_submatch_n": true, "regex.find_n": true,
	"regex.split": true, "regex.replace": true, "re_match": true, "regex.is_valid": true,
	// objects, arrays, sets, membership
	"object.get": true, "object.keys": true, "array.concat": true, "internal.member_2": true,
	"internal.member_3": true, "and": true, "or": true,
	// types
	"is_string": true, "is_number": true, "is_boolean": true, "is_null": true,
	"is_object": true, "is_array": true, "is_set": true, "type_name": true,
	"to_number": true,
}

// check is the static walk behind Supports. It returns "" when every statement
// and builtin is implemented, else the first thing that is not.
func (p *Program) check() string {
	var why string
	visit := func(s ir.Stmt) {
		if why != "" {
			return
		}
		switch s := s.(type) {
		case *ir.CallStmt:
			if _, ok := p.funcs[s.Func]; ok {
				return
			}
			if !allowedBuiltins[s.Func] {
				why = "builtin " + s.Func
				return
			}
			if p.bis[s.Func] == nil {
				why = "builtin without implementation " + s.Func
			}
			if b, ok := ast.BuiltinMap[s.Func]; ok && (b.Relation || b.Nondeterministic) {
				why = "relation or non-deterministic builtin " + s.Func
			}
		case *ir.WithStmt:
			why = "with"
		case *ir.CallDynamicStmt:
			why = "dynamic call"
		case *ir.ObjectMergeStmt:
			why = "object merge"
		case *ir.ReturnLocalStmt, *ir.BlockStmt, *ir.BreakStmt, *ir.DotStmt, *ir.LenStmt, *ir.ScanStmt,
			*ir.NotStmt, *ir.AssignIntStmt, *ir.AssignVarStmt, *ir.AssignVarOnceStmt, *ir.ResetLocalStmt,
			*ir.MakeNullStmt, *ir.MakeNumberIntStmt, *ir.MakeNumberRefStmt, *ir.MakeArrayStmt,
			*ir.MakeObjectStmt, *ir.MakeSetStmt, *ir.EqualStmt, *ir.NotEqualStmt, *ir.IsArrayStmt,
			*ir.IsObjectStmt, *ir.IsSetStmt, *ir.IsDefinedStmt, *ir.IsUndefinedStmt, *ir.ArrayAppendStmt,
			*ir.ObjectInsertStmt, *ir.ObjectInsertOnceStmt, *ir.SetAddStmt, *ir.NopStmt, *ir.ResultSetAddStmt:
		default:
			why = fmt.Sprintf("statement %T", s)
		}
	}
	for _, f := range p.funcs {
		walk(f.blocks, visit)
	}
	for _, e := range p.entries {
		walk(e.blocks, visit)
	}
	return why
}

func walk(blocks []*ir.Block, visit func(ir.Stmt)) {
	for _, b := range blocks {
		for _, s := range b.Stmts {
			visit(s)
			switch s := s.(type) {
			case *ir.BlockStmt:
				walk(s.Blocks, visit)
			case *ir.ScanStmt:
				walk([]*ir.Block{s.Block}, visit)
			case *ir.NotStmt:
				walk([]*ir.Block{s.Block}, visit)
			case *ir.WithStmt:
				walk([]*ir.Block{s.Block}, visit)
			}
		}
	}
}

// maxLocal returns 1 + the highest local index used, so a frame can be sized.
func maxLocal(blocks []*ir.Block, extra []ir.Local) int { //nolint:gocyclo,funlen // one case per IR statement that names a local
	m := int(ir.Unused)
	see := func(l ir.Local) {
		if int(l) > m {
			m = int(l)
		}
	}
	op := func(o ir.Operand) {
		switch l := o.Value.(type) {
		case ir.Local:
			see(l)
		case *ir.Local:
			see(*l)
		}
	}
	for _, l := range extra {
		see(l)
	}
	walk(blocks, func(s ir.Stmt) {
		switch s := s.(type) {
		case *ir.ReturnLocalStmt:
			see(s.Source)
		case *ir.CallStmt:
			for _, a := range s.Args {
				op(a)
			}
			see(s.Result)
		case *ir.DotStmt:
			op(s.Source)
			op(s.Key)
			see(s.Target)
		case *ir.LenStmt:
			op(s.Source)
			see(s.Target)
		case *ir.ScanStmt:
			see(s.Source)
			see(s.Key)
			see(s.Value)
		case *ir.AssignIntStmt:
			see(s.Target)
		case *ir.AssignVarStmt:
			op(s.Source)
			see(s.Target)
		case *ir.AssignVarOnceStmt:
			op(s.Source)
			see(s.Target)
		case *ir.ResetLocalStmt:
			see(s.Target)
		case *ir.MakeNullStmt:
			see(s.Target)
		case *ir.MakeNumberIntStmt:
			see(s.Target)
		case *ir.MakeNumberRefStmt:
			see(s.Target)
		case *ir.MakeArrayStmt:
			see(s.Target)
		case *ir.MakeObjectStmt:
			see(s.Target)
		case *ir.MakeSetStmt:
			see(s.Target)
		case *ir.EqualStmt:
			op(s.A)
			op(s.B)
		case *ir.NotEqualStmt:
			op(s.A)
			op(s.B)
		case *ir.IsArrayStmt:
			op(s.Source)
		case *ir.IsObjectStmt:
			op(s.Source)
		case *ir.IsSetStmt:
			op(s.Source)
		case *ir.IsDefinedStmt:
			see(s.Source)
		case *ir.IsUndefinedStmt:
			see(s.Source)
		case *ir.ArrayAppendStmt:
			op(s.Value)
			see(s.Array)
		case *ir.ObjectInsertStmt:
			op(s.Key)
			op(s.Value)
			see(s.Object)
		case *ir.ObjectInsertOnceStmt:
			op(s.Key)
			op(s.Value)
			see(s.Object)
		case *ir.SetAddStmt:
			op(s.Value)
			see(s.Set)
		case *ir.ResultSetAddStmt:
			see(s.Value)
		}
	})
	return m + 1
}
