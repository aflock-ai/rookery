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

package standards

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// D3 (docs/design/planned/alps2-linux-v5.md section 9): cilock verify prints a
// derived_level and the failed boundary checks; D13: the EK comparand label.

func issuedAgent() Observations {
	return Observations{Signed: true, Timestamped: true, Principal: PrincipalAgent, ChainsToPlatformAnchor: true}
}

func TestVerifyGuidanceNamesTheFailedBoundaryCheck(t *testing.T) {
	o := issuedAgent()
	o.Boundary = &BoundaryReport{
		Failed:  []BoundaryFailure{{Check: "B7", Reason: "the collection is not signed by the receipt's session key"}},
		EKTrust: "tenant-ekpub-allowlist", EKComparand: "aws-ec2-api",
	}
	g := ComputeSplit(Observations{}, o, ScopeVerify, AudienceHuman)
	if g.ALPS.DerivedLevel == nil || *g.ALPS.DerivedLevel != "ALPS-1" {
		t.Fatalf("derived_level = %v, want ALPS-1", g.ALPS.DerivedLevel)
	}
	if !strings.Contains(g.ALPS.Basis, "B7") {
		t.Fatalf("basis does not name the failed check: %q", g.ALPS.Basis)
	}
	js, err := json.Marshal(g.ALPS)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"derived_level":"ALPS-1"`, `"credited":false`, `"check":"B7"`, `"ek_trust":"tenant-ekpub-allowlist"`} {
		if !bytes.Contains(js, []byte(want)) {
			t.Errorf("JSON lacks %s: %s", want, js)
		}
	}
	var b bytes.Buffer
	g.WriteHuman(&b, "")
	for _, want := range []string{"derived level ALPS-1", "  B7 the collection is not signed", "ek.trust: tenant-ekpub-allowlist (comparand aws-ec2-api, declared by approver)"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("human output lacks %q:\n%s", want, b.String())
		}
	}
}

func TestVerifyGuidanceCreditsOnlyACreditedBoundary(t *testing.T) {
	o := issuedAgent()
	o.Boundary = &BoundaryReport{Credited: true, EKTrust: "manufacturer-chain"}
	o.BoundaryByObserver = true
	g := ComputeSplit(Observations{}, o, ScopeVerify, AudienceHuman)
	if *g.ALPS.DerivedLevel != "ALPS-2" {
		t.Fatalf("credited boundary derived %s, want ALPS-2", *g.ALPS.DerivedLevel)
	}

	// A boundary flag with a report that did not credit it never reaches
	// ALPS 2: the report is the evidence, the flag only its summary.
	o.Boundary = &BoundaryReport{Failed: []BoundaryFailure{{Check: "B9", Reason: "shared uid"}}}
	g = ComputeSplit(Observations{}, o, ScopeVerify, AudienceHuman)
	if *g.ALPS.DerivedLevel != "ALPS-1" {
		t.Fatalf("uncredited report derived %s, want ALPS-1", *g.ALPS.DerivedLevel)
	}

	// A flag with no report at all: no receipt was verified, so no credit.
	o.Boundary = nil
	g = ComputeSplit(Observations{}, o, ScopeVerify, AudienceHuman)
	if *g.ALPS.DerivedLevel != "ALPS-1" {
		t.Fatalf("flag without a report derived %s, want ALPS-1", *g.ALPS.DerivedLevel)
	}
	if o.ALPSEvidence().BoundaryByObserver {
		t.Fatal("ALPSEvidence credits a boundary flag with no report")
	}
}

// The run scope derives nothing: only a verifier derives a level.
func TestRunGuidanceHasNoDerivedLevel(t *testing.T) {
	g := ComputeSplit(Observations{}, issuedAgent(), ScopeRun, AudienceHuman)
	if g.ALPS.DerivedLevel != nil || g.ALPS.Boundary != nil {
		t.Fatalf("run scope carries derived_level %v / boundary %v", g.ALPS.DerivedLevel, g.ALPS.Boundary)
	}
}
