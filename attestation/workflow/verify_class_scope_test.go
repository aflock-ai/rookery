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
package workflow

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/policy"
)

type scopeRecorder struct {
	bareAttestor
	scope *policy.ClassScope
}

func (s *scopeRecorder) SetClassScope(c policy.ClassScope) { s.scope = &c }

func TestClassScopeReachesAnAttestorThatTakesIt(t *testing.T) {
	rec := &scopeRecorder{}
	vo := verifyOptions{}
	VerifyWithClassScope(policy.ClassScope{Classes: []string{"critical"}, MapDigest: "sha256:x"})(&vo)
	if err := applyOptionalVerifyCapabilities(rec, &vo); err != nil {
		t.Fatal(err)
	}
	if rec.scope == nil || rec.scope.MapDigest != "sha256:x" || len(rec.scope.Classes) != 1 {
		t.Fatalf("scope not applied: %+v", rec.scope)
	}
}

// An attestor that cannot take the scope would verify as if no class applied,
// so a supplied scope it cannot take is an error, never ignored.
func TestClassScopeRefusedWhenTheAttestorCannotTakeIt(t *testing.T) {
	vo := verifyOptions{}
	VerifyWithClassScope(policy.ClassScope{})(&vo)
	if err := applyOptionalVerifyCapabilities(bareAttestor{}, &vo); err == nil {
		t.Fatal("a bare attestor accepted a class scope")
	}
	if err := applyOptionalVerifyCapabilities(bareAttestor{}, &verifyOptions{}); err != nil {
		t.Fatalf("no scope must stay unconstrained: %v", err)
	}
}
