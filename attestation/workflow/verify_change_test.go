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

type changeRecorder struct {
	bareAttestor
	change *policy.ChangeContext
	calls  int
}

func (c *changeRecorder) SetChange(cc *policy.ChangeContext) { c.change, c.calls = cc, c.calls+1 }

func TestChangeReachesAnAttestorThatTakesIt(t *testing.T) {
	rec := &changeRecorder{}
	vo := verifyOptions{}
	VerifyWithChange(policy.ChangeContext{Repo: "github.com/acme/api", Head: "h"})(&vo)
	if err := applyOptionalVerifyCapabilities(rec, &vo); err != nil {
		t.Fatal(err)
	}
	if rec.change == nil || rec.change.Head != "h" || rec.change.Repo != "github.com/acme/api" {
		t.Fatalf("change not applied: %+v", rec.change)
	}

	// A reused attestor verifying without a change is cleared, never left
	// with the previous verify's change.
	if err := applyOptionalVerifyCapabilities(rec, &verifyOptions{}); err != nil {
		t.Fatal(err)
	}
	if rec.change != nil || rec.calls != 2 {
		t.Fatalf("a verify without a change kept %+v (calls %d)", rec.change, rec.calls)
	}
}

// An attestor that cannot take the change would read no policy inputs and
// waive nothing it was asked to judge, so a change it cannot take is an
// error; no change asks for nothing.
func TestChangeRefusedWhenTheAttestorCannotTakeIt(t *testing.T) {
	vo := verifyOptions{}
	VerifyWithChange(policy.ChangeContext{Head: "h"})(&vo)
	if err := applyOptionalVerifyCapabilities(bareAttestor{}, &vo); err == nil {
		t.Fatal("a bare attestor accepted a change")
	}
	if err := applyOptionalVerifyCapabilities(bareAttestor{}, &verifyOptions{}); err != nil {
		t.Fatalf("no change must stay accepted: %v", err)
	}
}
