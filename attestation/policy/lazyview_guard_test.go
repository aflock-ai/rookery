// jade:ring local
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
	"testing"

	"github.com/open-policy-agent/opa/rego"
	"github.com/stretchr/testify/require"
)

func TestPageFaultModulesUseInputWith(t *testing.T) {
	for name, tc := range map[string]struct {
		mod  string
		uses bool
	}{
		"plain":                    {"package p\ndeny[m] { input.a == 1; m := \"x\" }\n", false},
		"with input path":          {"package p\nr { input.a with input.a as 1 }\ndeny[m] { r; m := \"x\" }\n", true},
		"with deep input path":     {"package p\ndeny[m] { input.steps.b.c with input.steps.b.c as 1; m := \"x\" }\n", true},
		"with whole input":         {"package p\nr { input.a with input as {\"a\": 1} }\ndeny[m] { r; m := \"x\" }\n", false},
		"with data":                {"package p\nr { data.x with data.x as 1 }\ndeny[m] { r; m := \"x\" }\n", false},
		"with in a function":       {"package p\nf(x) { x == input.a with input.a as 2 }\ndeny[m] { f(1); m := \"x\" }\n", true},
		"with in a comprehension":  {"package p\ndeny[m] { xs := [y | y := input.a with input.a as 1]; m := \"x\" }\n", true},
		"alias of an input path":   {"package p\nimport input.scan as scan\nr { scan.failed with scan.failed as 0 }\ndeny[m] { r; m := \"x\" }\n", true},
		"unaliased import path":    {"package p\nimport input.scan\nr { scan.failed with scan.failed as 0 }\ndeny[m] { r; m := \"x\" }\n", true},
		"alias replaced whole":     {"package p\nimport input.scan as s\nr { s.failed with s as {\"failed\": 0} }\ndeny[m] { r; m := \"x\" }\n", true},
		"input alias with path":    {"package p\nimport input as i\nr { i.a with i.a as 1 }\ndeny[m] { r; m := \"x\" }\n", true},
		"input alias whole":        {"package p\nimport input as i\nr { i.a with i as {\"a\": 1} }\ndeny[m] { r; m := \"x\" }\n", false},
		"data import with":         {"package p\nimport data.x as x\nr { x with x as 1 }\ndeny[m] { r; m := \"x\" }\n", false},
		"input then data with":     {"package p\nr { input.a with input.a as 1 }\ns { data.x with data.x as 1 }\ndeny[m] { r; s; m := \"x\" }\n", true},
		"input then data one rule": {"package p\nr { input.a with input.a as 1 with data.x as 2 }\ns { data.y with data.y as 1 }\ndeny[m] { r; s; m := \"x\" }\n", true},
		"alias then data with":     {"package p\nimport input.scan as s\nr { s.f with s.f as 0 }\nq { data.y with data.y as 1 }\ndeny[m] { r; q; m := \"x\" }\n", true},
		"whole then data with":     {"package p\nr { input.a with input as {} }\ns { data.y with data.y as 1 }\ndeny[m] { r; s; m := \"x\" }\n", false},
		"does not parse":           {"package p\ndeny[m] { m := \n", true},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.uses, modulesUseInputWith([]RegoPolicy{{Name: "m", Module: []byte(tc.mod)}}))
		})
	}
	// Any module of the set counts.
	require.True(t, modulesUseInputWith([]RegoPolicy{
		{Name: "a", Module: []byte("package a\ndeny[m] { false; m := \"x\" }\n")},
		{Name: "b", Module: []byte("package b\nr { input.a with input.a as 1 }\n")},
	}))
}

// A placeholder whose bytes cannot be produced panics inside OPA's conversion.
// lazyGuard turns that into an error: never an admit, and a refusal when the
// context is done.
func TestPageFaultGuardMapsAFailedFaultToAnError(t *testing.T) {
	run := func(ctx context.Context, cancelDuringFault context.CancelFunc) error {
		boom := newDeferredBody("test/boom", func() ([]byte, error) {
			if cancelDuringFault != nil {
				cancelDuringFault()
			}
			return nil, errors.New("hydration failed")
		}, nil)
		in, err := lazyInputValue(map[string]interface{}{"steps": map[string]interface{}{"build": map[string]interface{}{"trace": boom}}})
		require.NoError(t, err)
		return lazyGuard(ctx, func() error {
			_, err := rego.New(rego.ParsedInput(in), rego.Query(`data.p.deny`),
				rego.Module("p.rego", "package p\ndeny[m] { input.steps.build.trace[_]; m := \"x\" }\n")).Eval(context.Background())
			return err
		})
	}
	err := run(context.Background(), nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "page fault")
	var refused ErrRegoEvaluationRefused
	require.False(t, errors.As(err, &refused), "a fault under a live context is an error")

	// The context ends while the fault runs: the failed fault is a refusal.
	ctx, cancel := context.WithCancel(context.Background())
	err = run(ctx, cancel)
	require.ErrorAs(t, err, &refused)
	require.Equal(t, "cancelled", refused.Code)
}

func TestPageFaultGuardPassesAnOrdinaryResultThrough(t *testing.T) {
	require.NoError(t, lazyGuard(context.Background(), func() error { return nil }))
	want := errors.New("denied")
	require.ErrorIs(t, lazyGuard(context.Background(), func() error { return want }), want)
}
