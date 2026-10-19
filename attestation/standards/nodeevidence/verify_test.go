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

package nodeevidence

import (
	"bytes"
	"crypto"
	"encoding/json"
	"slices"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
)

// valid is A1's credited base vector (testdata/vectors.json) with its
// BindPaths removed, so F1 credits it before B4m. Each case below changes one
// thing an attacker controls and names the check that must fail.
func valid(t *testing.T) (Inputs, Policy) {
	t.Helper()
	_, ins, pols, _ := loadVectors(t)
	in := ins[0]
	st, lb := openStatement(t, in)
	for i := range lb.Profile.Dropins {
		lb.Profile.Dropins[i].Directives = slices.DeleteFunc(lb.Profile.Dropins[i].Directives, func(d Directive) bool {
			return d.Section+"."+d.Key == "Service.BindPaths"
		})
	}
	lb.Profile.BoundarySHA256, _ = BoundaryDigest(lb.Profile)
	resign(t, &in, st, lb)
	return in, pols[0]
}

// openStatement reads the receipt statement without verifying it, so a case
// can change it and resign it with the node key.
func openStatement(t *testing.T, in Inputs) (intoto.Statement, LaunchBoundary) {
	t.Helper()
	var st intoto.Statement
	var lb LaunchBoundary
	if err := json.Unmarshal(in.Receipt.Envelope.Payload, &st); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(st.Predicate, &lb); err != nil {
		t.Fatal(err)
	}
	return st, lb
}

func resign(t *testing.T, in *Inputs, st intoto.Statement, lb LaunchBoundary) {
	t.Helper()
	st.Predicate = mustJSON(t, lb)
	signer := cryptoutil.NewECDSASigner(testKey(t, "nodeevidence-test-node"), crypto.SHA256)
	env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader(mustJSON(t, st)), dsse.SignWithSigners(signer))
	if err != nil {
		t.Fatal(err)
	}
	in.Receipt.Envelope = env
}

// The receipt cannot shrink the denied set, and no bind is credited (B4m).
func TestVerifyDeniedSetIsTheVerifiers(t *testing.T) {
	type tc struct {
		want Check
		mut  func(*LaunchBoundary)
	}
	cases := map[string]tc{
		"empty denied path": {CheckReadback, func(lb *LaunchBoundary) { lb.Denied[0].Path = "" }},
		"denied path twice": {CheckReadback, func(lb *LaunchBoundary) { lb.Denied = append(lb.Denied, lb.Denied[0]) }},
		"a benign workspace bind": {CheckMounts, func(lb *LaunchBoundary) {
			lb.Profile.Dropins[0].Directives = append(lb.Profile.Dropins[0].Directives, Directive{"Service", "BindPaths", "/srv/agent1/ws:/workspace"})
			lb.Profile.BoundarySHA256, _ = BoundaryDigest(lb.Profile)
		}},
	}
	for _, p := range RequiredDeniedPaths {
		omit := func(d DeniedPath) bool { return d.Path == p }
		cases["omits "+p] = tc{CheckReadback, func(lb *LaunchBoundary) { lb.Denied = slices.DeleteFunc(lb.Denied, omit) }}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			in, p := valid(t)
			st, lb := openStatement(t, in)
			tc.mut(&lb)
			resign(t, &in, st, lb)
			r := Verify(in, p)
			if r.Credited || !slices.ContainsFunc(r.Failed, func(f Failure) bool { return f.Check == tc.want }) {
				t.Fatalf("want %s to fail, got %+v", tc.want, r.Failed)
			}
		})
	}
}
