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

// These tests mutate package-level budgets: no t.Parallel().

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/ast"
	"github.com/stretchr/testify/require"
)

const askModule = "package judge.humanrequest\n\nneeds_person[r] {\n\tinput.action.type == \"delete\"\n\tr := {\"reason\": \"risky_action\"}\n}\n"

func TestEvaluateRegoQuery_AnswersTheDocument(t *testing.T) {
	mods := []RegoPolicy{{Name: "ask.rego", Module: []byte(askModule)}}
	v, defined, err := EvaluateRegoQuery(context.Background(), "data.judge.humanrequest.needs_person", mods,
		map[string]any{"action": map[string]any{"type": "delete"}})
	require.NoError(t, err)
	require.True(t, defined)
	require.Len(t, v, 1)

	v, defined, err = EvaluateRegoQuery(context.Background(), "data.judge.humanrequest.needs_person", mods, map[string]any{})
	require.NoError(t, err)
	require.True(t, defined, "a partial set with no element is defined and empty")
	require.Empty(t, v)

	_, defined, err = EvaluateRegoQuery(context.Background(), "data.judge.other.needs_person", mods, map[string]any{})
	require.NoError(t, err)
	require.False(t, defined)
}

// A module that names a builtin outside the sandbox does not compile.
func TestEvaluateRegoQuery_RefusesUnsafeBuiltins(t *testing.T) {
	for _, call := range []string{`http.send({"method": "get", "url": "http://x"})`, `opa.runtime()`, `net.lookup_ip_addr("x")`,
		`net.cidr_contains("10.0.0.0/8", "10.0.0.1")`, `net.cidr_intersects("10.0.0.0/8", "10.0.0.0/9")`,
		`net.cidr_merge(["10.0.0.0/8"])`, `net.cidr_expand("10.0.0.0/30")`} {
		mod := "package judge.humanrequest\n\nneeds_person[r] {\n\tr := " + call + "\n}\n"
		_, _, err := EvaluateRegoQuery(context.Background(), "data.judge.humanrequest.needs_person",
			[]RegoPolicy{{Name: "bad.rego", Module: []byte(mod)}}, map[string]any{})
		require.Error(t, err, call)
	}
}

// Out of time or memory, or a cancelled caller, is a refusal, never an
// undefined or empty answer. Each budget runs alone, so the other cannot trip
// first.
func TestEvaluateRegoQuery_BudgetsAreRefusals(t *testing.T) {
	const q = "data.judge.humanrequest.needs_person"
	t.Run("timeout", func(t *testing.T) {
		slow := "package judge.humanrequest\n\nneeds_person[r] {\n\tcount([x | x := numbers.range(1, 20000000)[_]; x < 0]) > 0\n\tr := 1\n}\n"
		withRegoDeadline(t, time.Millisecond)
		_, _, err := EvaluateRegoQuery(context.Background(), q, []RegoPolicy{{Name: "slow.rego", Module: []byte(slow)}}, map[string]any{})
		var refusal ErrRegoEvaluationRefused
		require.True(t, errors.As(err, &refusal), "got %v", err)
		require.Equal(t, "timeout", refusal.Code)
	})
	t.Run("memory", func(t *testing.T) {
		withRegoMemoryBudgetForTest(t, 16<<20)
		bomb := "package judge.humanrequest\n\nneeds_person[r] {\n\tx := numbers.range(1, 5000000)\n\tcount(x) > 0\n\tr := 1\n}\n"
		_, _, err := EvaluateRegoQuery(context.Background(), q, []RegoPolicy{{Name: "bomb.rego", Module: []byte(bomb)}}, map[string]any{})
		var refusal ErrRegoEvaluationRefused
		require.True(t, errors.As(err, &refusal), "got %v", err)
		require.Equal(t, "memory", refusal.Code)
	})
	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, _, err := EvaluateRegoQuery(ctx, q, []RegoPolicy{{Name: "ask.rego", Module: []byte(askModule)}}, map[string]any{})
		var refusal ErrRegoEvaluationRefused
		require.True(t, errors.As(err, &refusal), "a cancelled caller must be a refusal, got %v", err)
	})
}

// The check runs on the compiled modules inside the evaluation's budget: an
// error from it is returned with nothing evaluated, and time it spends counts
// against the clock, so a slow check is a refusal, not an answer.
func TestEvaluateRegoQueryChecked_CheckRunsInsideTheBudget(t *testing.T) {
	const q = "data.judge.humanrequest.needs_person"
	mods := []RegoPolicy{{Name: "ask.rego", Module: []byte(askModule)}}
	in := map[string]any{"action": map[string]any{"type": "delete"}}

	saw := false
	v, defined, err := EvaluateRegoQueryChecked(context.Background(), q, mods, in, func(c *ast.Compiler) error {
		saw = c.Modules["ask.rego"] != nil
		return nil
	})
	require.NoError(t, err)
	require.True(t, saw, "the check sees the compiled module")
	require.True(t, defined)
	require.Len(t, v, 1)

	boom := errors.New("refused by check")
	_, defined, err = EvaluateRegoQueryChecked(context.Background(), q, mods, in, func(*ast.Compiler) error { return boom })
	require.ErrorIs(t, err, boom)
	require.False(t, defined)

	// A check (or a compile) past the deadline is cut off there: the call
	// returns a refusal at the deadline, not when the slow work finishes.
	withRegoDeadline(t, 20*time.Millisecond)
	release := make(chan struct{})
	defer close(release)
	start := time.Now()
	_, _, err = EvaluateRegoQueryChecked(context.Background(), q, mods, in, func(*ast.Compiler) error {
		<-release
		return nil
	})
	var refusal ErrRegoEvaluationRefused
	require.True(t, errors.As(err, &refusal), "a check past the deadline must be a refusal, got %v", err)
	require.Equal(t, "timeout", refusal.Code)
	require.Less(t, time.Since(start), 2*time.Second, "the call waited for the check instead of the deadline")
}

// An already-cancelled caller is refused before anything is parsed.
func TestEvaluateRegoQueryChecked_CancelledCallerParsesNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	_, _, err := EvaluateRegoQueryChecked(ctx, "data.judge.humanrequest.needs_person",
		[]RegoPolicy{{Name: "ask.rego", Module: []byte(askModule)}}, map[string]any{}, func(*ast.Compiler) error { called = true; return nil })
	var refusal ErrRegoEvaluationRefused
	require.True(t, errors.As(err, &refusal), "got %v", err)
	require.False(t, called)
}

// Two modules under one name would silently drop one.
func TestEvaluateRegoQuery_RefusesADuplicateModuleName(t *testing.T) {
	mods := []RegoPolicy{{Name: "a.rego", Module: []byte(askModule)}, {Name: "a.rego", Module: []byte("package other\n\nx := 1\n")}}
	_, _, err := EvaluateRegoQuery(context.Background(), "data.judge.humanrequest.needs_person", mods, map[string]any{})
	require.Error(t, err)
}

// Compilations a deadline abandoned keep their slot until they exit, so a
// call that finds every slot held is refused at its own deadline rather than
// starting another.
func TestEvaluateRegoQueryChecked_CompilationsAreBounded(t *testing.T) {
	prev := regoCompileSlots
	slots := make(chan struct{}, 1)
	regoCompileSlots = slots
	t.Cleanup(func() { regoCompileSlots = prev })
	withRegoDeadline(t, 20*time.Millisecond)
	release := make(chan struct{})
	mods := []RegoPolicy{{Name: "ask.rego", Module: []byte(askModule)}}
	const q = "data.judge.humanrequest.needs_person"
	stuck := func(*ast.Compiler) error { <-release; return nil }
	var refusal ErrRegoEvaluationRefused
	_, _, err := EvaluateRegoQueryChecked(context.Background(), q, mods, map[string]any{}, stuck)
	require.True(t, errors.As(err, &refusal), "first: %v", err)
	ran := false
	_, _, err = EvaluateRegoQueryChecked(context.Background(), q, mods, map[string]any{}, func(*ast.Compiler) error { ran = true; return nil })
	require.True(t, errors.As(err, &refusal), "second: %v", err)
	require.False(t, ran, "a second compilation started while the abandoned one held the only slot")
	close(release)
	require.Eventually(t, func() bool { return len(slots) == 0 }, 2*time.Second, 5*time.Millisecond)
	_, defined, err := EvaluateRegoQueryChecked(context.Background(), q, mods, map[string]any{"action": map[string]any{"type": "delete"}}, nil)
	require.NoError(t, err)
	require.True(t, defined)
}
