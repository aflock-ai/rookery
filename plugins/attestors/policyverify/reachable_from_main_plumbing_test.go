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

package policyverify

import (
	"context"
	"testing"

	"github.com/aflock-ai/rookery/attestation/policy"
)

// The main-reachability answer reaches this attestor through the anonymous
// interface attestation/workflow/verify.go asserts, and from it the engine.
// A silent miss would turn every subjectFrom verify into a refusal the caller
// believes it answered.
func TestAttestor_ReachableFromMainReachesTheEngine(t *testing.T) {
	a := New()
	before := len(a.optionalVerifyOpts())
	var att any = a
	rf, ok := att.(interface{ SetReachableFromMain(policy.MainReachability) })
	if !ok {
		t.Fatal("*Attestor does not satisfy interface{ SetReachableFromMain(policy.MainReachability) }; " +
			"attestation/workflow/verify.go asserts exactly this shape")
	}
	rf.SetReachableFromMain(func(context.Context, string) (bool, error) { return true, nil })
	if got := len(a.optionalVerifyOpts()); got != before+1 {
		t.Fatalf("optionalVerifyOpts: %d options, want %d", got, before+1)
	}
}

// The served-main answer reaches the engine the same way.
func TestAttestor_ServedMainReachesTheEngine(t *testing.T) {
	a := New()
	before := len(a.optionalVerifyOpts())
	var att any = a
	sm, ok := att.(interface{ SetServedMain(policy.ServedMain) })
	if !ok {
		t.Fatal("*Attestor does not satisfy interface{ SetServedMain(policy.ServedMain) }; " +
			"attestation/workflow/verify.go asserts exactly this shape")
	}
	sm.SetServedMain(func(context.Context, string) (bool, error) { return true, nil })
	if got := len(a.optionalVerifyOpts()); got != before+1 {
		t.Fatalf("optionalVerifyOpts: %d options, want %d", got, before+1)
	}
}

// The merge base (docs/design/planned/review-base-binding.md) reaches the
// engine the same way.
func TestAttestor_MergeBaseReachesTheEngine(t *testing.T) {
	a := New()
	before := len(a.optionalVerifyOpts())
	var att any = a
	mb, ok := att.(interface{ SetMergeBase(policy.MergeBase) })
	if !ok {
		t.Fatal("*Attestor does not satisfy interface{ SetMergeBase(policy.MergeBase) }; " +
			"attestation/workflow/verify.go asserts exactly this shape")
	}
	mb.SetMergeBase(func(context.Context) (string, error) { return "", nil })
	if got := len(a.optionalVerifyOpts()); got != before+1 {
		t.Fatalf("optionalVerifyOpts: %d options, want %d", got, before+1)
	}
}

// The change a policy's additions and waivers are judged against
// (policy.WithChange) reaches the engine the same way, and nil clears it.
func TestAttestor_ChangeReachesTheEngine(t *testing.T) {
	a := New()
	before := len(a.optionalVerifyOpts())
	var att any = a
	ch, ok := att.(interface{ SetChange(*policy.ChangeContext) })
	if !ok {
		t.Fatal("*Attestor does not satisfy interface{ SetChange(*policy.ChangeContext) }; " +
			"attestation/workflow/verify.go asserts exactly this shape")
	}
	ch.SetChange(&policy.ChangeContext{Head: "h"})
	if got := len(a.optionalVerifyOpts()); got != before+1 {
		t.Fatalf("optionalVerifyOpts: %d options, want %d", got, before+1)
	}
	ch.SetChange(nil)
	if got := len(a.optionalVerifyOpts()); got != before {
		t.Fatalf("a cleared change still adds an option: %d, want %d", got, before)
	}
}
