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

import "github.com/open-policy-agent/opa/ast"

// lazyInputValue converts a native input (the shape buildRegoInput returns,
// possibly holding lazyBody placeholders) into the OPA value an evaluation
// reads, lazily where stock OPA allows: down a pure map[string]interface{}
// chain. Call it once per evaluation and never share the result between
// evaluations or goroutines: ast.LazyObject keeps a per-object conversion cache
// that is not goroutine-safe (17 races measured, OPA-DEEP-DIVE.md 1.2), and a
// policy that uses `with input.<path>` mutates it. The deny pass and the
// missing-field probe of ONE evaluation may share it; they run in sequence.
//
// A native input that is not a map (an array, a scalar, null) converts
// strictly, which is what the eager path does with it.
func lazyInputValue(input interface{}) (ast.Value, error) {
	if m, ok := input.(map[string]interface{}); ok {
		return ast.LazyObject(m), nil
	}
	return ast.InterfaceToValue(input)
}
