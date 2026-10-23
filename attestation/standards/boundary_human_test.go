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
	"fmt"
	"strings"
	"testing"
)

// The human ALPS 2 launch-boundary block (docs/architecture/alps2-contract.md
// names B1 to B9 as the only checks today) is rendered from the same
// BoundaryReport the JSON carries: no second evaluation, no fact the report
// does not hold.

const boundaryHeader = "ALPS 2 launch boundary"

// boundaryBlock is the human output from the boundary header to the end.
func boundaryBlock(t *testing.T, r *BoundaryReport) string {
	t.Helper()
	o := issuedAgent()
	o.Boundary = r
	o.BoundaryByObserver = r != nil && r.Credited
	g := ComputeSplit(Observations{}, o, ScopeVerify, AudienceHuman)
	var b bytes.Buffer
	g.WriteHuman(&b, "")
	out := b.String()
	i := strings.Index(out, boundaryHeader)
	if i < 0 {
		return ""
	}
	return out[i:]
}

func TestBoundaryHumanCredited(t *testing.T) {
	got := boundaryBlock(t, &BoundaryReport{Credited: true, EKTrust: "manufacturer-chain"})
	want := "" +
		"ALPS 2 launch boundary                                     credited\n" +
		"  B1  receipt signed by the registered node key            ok\n" +
		"  B2  registration anchored, in date, unrevoked            ok\n" +
		"  B3  node key held in an attested TPM                     ok\n" +
		"  B4  launch profile published and recomputed              ok\n" +
		"  B5  launch facts read back by the node                   ok\n" +
		"  B6  agent, cilock and interpreters measured              ok\n" +
		"  B7  collection signed by the receipt's session key       ok\n" +
		"  B8  receipt timestamped inside the registration window   ok\n" +
		"  B9  dedicated agent uid, coverage stated                 ok\n"
	if got != want {
		t.Fatalf("credited block:\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}

func TestBoundaryHumanOneFailure(t *testing.T) {
	got := boundaryBlock(t, &BoundaryReport{Failed: []BoundaryFailure{
		{Check: "B2", Reason: `the node registration is not known to be unrevoked ("revoked")`},
	}})
	want := "" +
		"ALPS 2 launch boundary                                     not credited\n" +
		"  B2 the node registration is not known to be unrevoked (\"revoked\")\n"
	if got != want {
		t.Fatalf("one-failure block:\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}

// Several failures print in report order, each reason verbatim, and a fix
// line only where the report names one: the offline-revocation note fixes B2,
// and nothing names a fix for B4m, B7 or B9.
func TestBoundaryHumanSeveralFailures(t *testing.T) {
	got := boundaryBlock(t, severalFailures())
	want := "" +
		"ALPS 2 launch boundary                                     not credited\n" +
		"  B2 the node registration is not known to be unrevoked (\"unknown\")\n" +
		"     fix: the registration was read from a file, which carries no revocation state; verify without --boundary-receipt and --node-registration so the platform's live registration is read\n" +
		"  B4m the agent's mount table is not verified yet (B4m), so the workspace bind \"/w\" is not credited\n" +
		"  B7 the collection is not signed by the receipt's session key\n" +
		"  B9 the agent uid was not exclusive to the unit at launch (shared-uid launches are capped at ALPS 1)\n" +
		"  B9 the coverage statement is {}, want later_images=not-covered\n"
	if got != want {
		t.Fatalf("several-failures block:\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}

func severalFailures() *BoundaryReport {
	return &BoundaryReport{
		Failed: []BoundaryFailure{
			{Check: "B2", Reason: `the node registration is not known to be unrevoked ("unknown")`},
			{Check: "B4m", Reason: `the agent's mount table is not verified yet (B4m), so the workspace bind "/w" is not credited`},
			{Check: "B7", Reason: "the collection is not signed by the receipt's session key"},
			{Check: "B9", Reason: "the agent uid was not exclusive to the unit at launch (shared-uid launches are capped at ALPS 1)"},
			{Check: "B9", Reason: "the coverage statement is {}, want later_images=not-covered"},
		},
		EKTrust: "tenant-ekpub-allowlist",
		Notes:   []string{"revocation_unchecked_offline"},
	}
}

// A note whose check did not fail names no fix: there is nothing to fix.
func TestBoundaryHumanNoteWithoutItsFailure(t *testing.T) {
	got := boundaryBlock(t, &BoundaryReport{
		Failed: []BoundaryFailure{{Check: "B7", Reason: "x"}},
		Notes:  []string{"revocation_unchecked_offline"},
	})
	if strings.Contains(got, "fix:") {
		t.Fatalf("fix printed for a check that did not fail:\n%s", got)
	}
}

// No boundary report, run scope or verify scope: no block at all.
func TestBoundaryHumanAbsent(t *testing.T) {
	if got := boundaryBlock(t, nil); got != "" {
		t.Fatalf("verify with no boundary report printed:\n%s", got)
	}
	var b bytes.Buffer
	ComputeSplit(Observations{}, issuedAgent(), ScopeRun, AudienceHuman).WriteHuman(&b, "")
	if strings.Contains(b.String(), boundaryHeader) {
		t.Fatalf("run scope printed a boundary block:\n%s", b.String())
	}
}

// The JSON the human block is read from is unchanged by it: pinned byte for
// byte, so a renderer change that leaks into the report fails here.
func TestBoundaryReportJSONPinned(t *testing.T) {
	js, err := json.Marshal(severalFailures())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"credited":false,"failed_checks":[` +
		`{"check":"B2","reason":"the node registration is not known to be unrevoked (\"unknown\")"},` +
		`{"check":"B4m","reason":"the agent's mount table is not verified yet (B4m), so the workspace bind \"/w\" is not credited"},` +
		`{"check":"B7","reason":"the collection is not signed by the receipt's session key"},` +
		`{"check":"B9","reason":"the agent uid was not exclusive to the unit at launch (shared-uid launches are capped at ALPS 1)"},` +
		`{"check":"B9","reason":"the coverage statement is {}, want later_images=not-covered"}],` +
		`"ek_trust":"tenant-ekpub-allowlist",` +
		`"collection":{"gitoid":""},"receipt":{"gitoid":""},"registration":{"gitoid":""},` +
		`"notes":["revocation_unchecked_offline"]}`
	if string(js) != want {
		t.Fatalf("boundary JSON changed:\n got %s\nwant %s", js, want)
	}
}

// The page shows B1 to B9 with the words `cilock verify` prints: the same
// nine, in order, each label the human block uses.
func TestBoundaryChecksAreTheVerifierLabels(t *testing.T) {
	got := BoundaryChecks()
	if len(got) != 9 {
		t.Fatalf("want B1 to B9, got %d checks", len(got))
	}
	var b strings.Builder
	writeBoundaryBlock(&b, "", &BoundaryReport{Credited: true})
	for i, c := range got {
		if want := fmt.Sprintf("B%d", i+1); c.ID != want {
			t.Fatalf("check %d is %s, want %s", i, c.ID, want)
		}
		if !strings.Contains(b.String(), c.ID+"  "+c.Label) {
			t.Fatalf("%s %q is not what verify prints:\n%s", c.ID, c.Label, b.String())
		}
	}
}
