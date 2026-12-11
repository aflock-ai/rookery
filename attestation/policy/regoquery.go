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
	"errors"
	"fmt"

	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
)

// ErrRegoQueryAmbiguous is a query that answered more than one value: the
// caller asked for one document and cannot pick among several.
var ErrRegoQueryAmbiguous = errors.New("rego query answered more than one value")

// unsafeRegoBuiltins is the builtins a policy module may not call at all:
// compiling a module that names one fails. The same set evaluateRegoInput
// (rego.go) passes inline; TestEvaluateRegoQuery_RefusesUnsafeBuiltins holds
// this one to it.
func unsafeRegoBuiltins() map[string]struct{} {
	out := map[string]struct{}{
		"net.cidr_contains":   {},
		"net.cidr_intersects": {},
		"net.cidr_merge":      {},
		"net.cidr_expand":     {},
	}
	for name := range disallowedBuiltins {
		out[name] = struct{}{}
	}
	return out
}

// EvaluateRegoQuery evaluates query (one document, e.g.
// "data.judge.humanrequest.needs_person") over modules and input in the same
// sandbox EvaluateRegoPolicy runs a deny query in: the restricted builtins,
// strict builtin errors, the evaluation clock (regoEvalTimeout) and the memory
// budget (regomemory.go). It answers the document's value and whether it was
// defined. Running out of time or memory, or a cancelled parent, is an
// ErrRegoEvaluationRefused, never an undefined answer: a caller must not read a
// refusal as "the policy says nothing" (docs/design/planned/human-request.md).
func EvaluateRegoQuery(parent context.Context, query string, modules []RegoPolicy, input interface{}) (interface{}, bool, error) {
	return EvaluateRegoQueryChecked(parent, query, modules, input, nil)
}

// EvaluateRegoQueryChecked is EvaluateRegoQuery with check run over the
// compiled modules before the query is evaluated. Parsing, compiling and
// check all run inside the same clock and memory budget as the evaluation, on
// the one compilation the evaluation then uses. An error from check is
// returned and nothing is evaluated.
func EvaluateRegoQueryChecked(parent context.Context, query string, modules []RegoPolicy, input interface{}, check func(*ast.Compiler) error) (interface{}, bool, error) {
	ctx, cancel := context.WithTimeout(parent, regoEvalTimeout)
	defer cancel()
	ctx, stop := withRegoMemoryBudget(ctx)
	defer stop()
	refused := func() error { return ErrRegoEvaluationRefused{Code: regoRefusalCode(ctx), cause: ctx.Err()} }

	if ctx.Err() != nil {
		return nil, false, refused()
	}
	// Parsing, compiling and check do not take a context, so they run on
	// their own goroutine and the call returns at the deadline or the memory
	// budget instead of waiting for them; a late result is dropped.
	type prepared struct {
		c   *ast.Compiler
		err error
	}
	// A slot bounds the compilations in flight, including ones a deadline
	// abandoned: the slot is held until the goroutine itself exits.
	slots := regoCompileSlots
	select {
	case slots <- struct{}{}:
	case <-ctx.Done():
		return nil, false, refused()
	}
	done := make(chan prepared, 1)
	go func() {
		defer func() { <-slots }()
		c, err := compileRegoModules(modules, check)
		done <- prepared{c, err}
	}()
	var c *ast.Compiler
	select {
	case <-ctx.Done():
		return nil, false, refused()
	case p := <-done:
		if ctx.Err() != nil {
			return nil, false, refused()
		}
		if p.err != nil {
			return nil, false, p.err
		}
		c = p.c
	}
	rs, err := rego.New(
		rego.Query(query),
		rego.Input(input),
		rego.Compiler(c),
		rego.Capabilities(restrictedCapabilities()),
		rego.UnsafeBuiltins(unsafeRegoBuiltins()),
		rego.StrictBuiltinErrors(true),
	).Eval(ctx)
	if ctx.Err() != nil {
		return nil, false, refused()
	}
	if err != nil {
		return nil, false, err
	}
	switch {
	case len(rs) == 0:
		return nil, false, nil
	case len(rs) > 1 || len(rs[0].Expressions) != 1:
		return nil, false, ErrRegoQueryAmbiguous
	}
	return rs[0].Expressions[0].Value, true, nil
}

// regoCompileSlots bounds the EvaluateRegoQueryChecked compilations running
// at once, abandoned ones included, so calls past their deadline cannot pile
// up compilations in the process. A var so a test can shrink it.
var regoCompileSlots = make(chan struct{}, 8)

// compileRegoModules parses and compiles modules under the restricted
// capabilities and runs check over the result.
func compileRegoModules(modules []RegoPolicy, check func(*ast.Compiler) error) (*ast.Compiler, error) {
	parsed := make(map[string]*ast.Module, len(modules))
	for _, m := range modules {
		p, err := ast.ParseModule(m.Name, string(m.Module))
		if err != nil {
			return nil, err
		}
		if p == nil {
			return nil, fmt.Errorf("rego module %s is empty", m.Name)
		}
		if _, dup := parsed[m.Name]; dup {
			return nil, fmt.Errorf("rego module name %s is given twice", m.Name)
		}
		parsed[m.Name] = p
	}
	c := ast.NewCompiler().WithCapabilities(restrictedCapabilities()).WithUnsafeBuiltins(unsafeRegoBuiltins())
	c.Compile(parsed)
	if c.Failed() {
		return nil, c.Errors
	}
	if check != nil {
		if err := check(c); err != nil {
			return nil, err
		}
	}
	return c, nil
}
