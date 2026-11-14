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
	"fmt"
	"sync"

	"github.com/open-policy-agent/opa/ast"
)

// lazyGuard runs one evaluation over a lazy input. OPA's lazy object converts a
// child with MustInterfaceToValue, so a placeholder whose bytes cannot be
// produced panics inside Eval, and nothing in topdown recovers (OPA-DEEP-DIVE.md
// 1.2 item 6). The panic becomes an evaluation error here, and an error is
// never an admit (invariant I2; Rego.lean fault_rejects). If the context is
// already done the fault is a refusal, exactly as an engine error under a done
// context is (rego.go evaluateRegoInput): a cancelled evaluation never reads as
// a verdict.
func lazyGuard(ctx context.Context, eval func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			cause := fmt.Errorf("rego page fault failed: %v", r)
			if ctx.Err() != nil {
				err = ErrRegoEvaluationRefused{Code: regoRefusalCode(ctx), cause: cause}
				return
			}
			err = cause
		}
	}()
	return eval()
}

var (
	lazyWithMu    sync.Mutex
	lazyWithCache = map[[32]byte]bool{}
)

// modulesUseInputWith reports whether any module overrides a path under input
// with `with`. `with input.<path> as v` copies the input and mutates the copy
// (topdown/input.go mergeTermWithValues), but a lazy object's Copy returns the
// object itself, so the override leaks into every later rule and query that
// shares the instance (4 of 4 shapes diverged, OPA-DEEP-DIVE.md 1.4). Such a
// policy set evaluates over the strict input. `with input as v` (the whole
// document) replaces the term and is safe. A module that does not parse counts
// as using it: the strict path is the one that reports the parse error.
func modulesUseInputWith(policies []RegoPolicy) bool {
	key := lintSetKey(policies)
	lazyWithMu.Lock()
	cached, ok := lazyWithCache[key]
	lazyWithMu.Unlock()
	if ok {
		return cached
	}
	uses := false
	for _, p := range policies {
		mod, err := ast.ParseModule(p.Name, string(p.Module))
		if err != nil || mod == nil {
			uses = true
			break
		}
		inputs := inputImportDepths(mod)
		ast.WalkWiths(mod, func(w *ast.With) bool {
			// Accumulate: WalkWiths only skips this node's children when the
			// callback returns true, it does not stop sibling traversal, so a
			// plain assignment lets a later non-input target erase a match.
			uses = uses || withTargetsInputPath(w.Target.Value, inputs)
			return uses
		})
		if uses {
			break
		}
	}
	lazyWithMu.Lock()
	defer lazyWithMu.Unlock()
	if len(lazyWithCache) < failOpenLintCacheMax {
		lazyWithCache[key] = uses
	}
	return uses
}

// inputImportDepths maps each name `import input...` binds in mod to the number
// of terms of the imported path (`import input.scan as s` binds s to 2, `import
// input as i` binds i to 1). ast.ParseModule leaves an import unresolved, so a
// `with` target spelled through one of these names is still a path under input.
func inputImportDepths(mod *ast.Module) map[ast.Var]int {
	out := map[ast.Var]int{}
	for _, imp := range mod.Imports {
		ref, isRef := imp.Path.Value.(ast.Ref)
		if !isRef || len(ref) == 0 || !ref[0].Equal(ast.InputRootDocument) {
			continue
		}
		if name := imp.Name(); name != "" {
			out[name] = len(ref)
		}
	}
	return out
}

// withTargetsInputPath reports whether a `with` target overrides a path under
// input, directly or through an import alias. The whole document (`input`, or
// an alias of it with no path after it) is a replacement and is safe.
func withTargetsInputPath(target ast.Value, inputs map[ast.Var]int) bool {
	switch t := target.(type) {
	case ast.Ref:
		if len(t) == 0 {
			return false
		}
		if t[0].Equal(ast.InputRootDocument) {
			return len(t) > 1
		}
		if v, ok := t[0].Value.(ast.Var); ok {
			if depth, imported := inputs[v]; imported {
				return depth+len(t)-1 > 1
			}
		}
	case ast.Var:
		return inputs[t] > 1
	}
	return false
}
