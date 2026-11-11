// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package policyverify

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/policy"
)

// workflow.applyOptionalVerifyCapabilities asserts exactly this interface; a
// rename would silently drop the scope, so this pins it.
func TestAttestorSatisfiesClassScopeSetter(t *testing.T) {
	var att any = New()
	cs, ok := att.(interface{ SetClassScope(policy.ClassScope) })
	if !ok {
		t.Fatal("*Attestor does not satisfy interface{ SetClassScope(policy.ClassScope) }")
	}
	a := att.(*Attestor)
	if len(a.optionalVerifyOpts()) != 0 {
		t.Fatal("a fresh attestor carries options")
	}
	cs.SetClassScope(policy.ClassScope{Classes: []string{"critical"}})
	if len(a.optionalVerifyOpts()) != 1 {
		t.Fatal("the class scope did not become a verify option")
	}
}
