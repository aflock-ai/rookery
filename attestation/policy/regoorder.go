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
	"fmt"
	"sort"

	"github.com/open-policy-agent/opa/ast"
)

// OPA does not evaluate a rule body in source order: its compiler reorders
// each body for safety, so an expression runs once the variables it needs
// are bound, and `s != "ok"; s = input.status` reads input.status first. A
// probe built from "the expressions before j" in source order copies
// `s != "ok"` without what binds s, which does not compile, and alias
// tracking misses that s is input.status.
//
// So every walker takes OPA's own order. orderScope records, for every
// expression of the compiled policy set (comprehension bodies included), its
// position in the body the compiler produced, keyed by source position;
// safeOrder sorts a parsed body by it. Re-deriving OPA's safety rules here
// (structural unification, output arguments, imports, references into
// variables bound later) missed one case per review round; reading the
// compiler's result cannot.

// orderScope maps a source position to its place in OPA's compiled body.
type orderScope struct {
	pos map[string]int
}

// compiledOrder compiles policies as the evaluator does and indexes every
// compiled expression by source position. A set that does not compile gets an
// empty scope: the evaluator refuses it anyway, and safeOrder then keeps
// source order.
func compiledOrder(policies []RegoPolicy) orderScope {
	scope := orderScope{pos: map[string]int{}}
	compiled, _, err := compileRegoSet(policies)
	if err != nil {
		return scope
	}
	for _, m := range compiled {
		ast.WalkBodies(m, func(b ast.Body) bool {
			for i, e := range b {
				key := locKey(e.Location)
				if key == "" {
					continue
				}
				// Compiler rewrites can split one expression into several
				// with its position; the first marks where it runs.
				if old, ok := scope.pos[key]; !ok || i < old {
					scope.pos[key] = i
				}
			}
			return false
		})
	}
	return scope
}

// safeOrder returns body's expressions in the order OPA's compiler evaluates
// them. When any expression is missing from scope (a set that did not
// compile, a module the compiler renamed), body comes back in source order,
// which is what the probes did before.
func safeOrder(body ast.Body, scope orderScope) ast.Body {
	pos := make([]int, len(body))
	for i, e := range body {
		p, ok := scope.pos[locKey(e.Location)]
		if !ok {
			return body
		}
		pos[i] = p
	}
	idx := make([]int, len(body))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return pos[idx[a]] < pos[idx[b]] })
	out := make(ast.Body, len(body))
	for i, j := range idx {
		out[i] = body[j]
	}
	return out
}

func locKey(l *ast.Location) string {
	if l == nil {
		return ""
	}
	return fmt.Sprintf("%s:%d", l.File, l.Offset)
}
