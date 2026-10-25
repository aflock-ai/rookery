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
	"reflect"
	"testing"
)

// declaredPlacement is the row a Mac node writes today: its sign.sock check
// reads only the peer's euid and the job, so placement is its word.
var declaredPlacement = Fact{Fact: FactSignerPeerPlacement, Value: PlacementDeclared, Status: StatusConfigured, Source: "node:/sign.sock"}

// Only one row proves placement: the ES tree's, observed by the node, once.
// Every other value, status, source or count is not proof, the node's
// declared row first among them.
func TestSignerPeerPlacementOnlyTheESTreeObservedIsProven(t *testing.T) {
	proven := Fact{Fact: FactSignerPeerPlacement, Value: PlacementESTree, Status: StatusObserved, Source: "node:/es"}
	if !SignerPeerPlacementProven([]Fact{proven}) {
		t.Fatal("the positive control: an observed ES-tree placement is proven")
	}
	cases := map[string][]Fact{"no row": nil, "the node's declared row": {declaredPlacement},
		"twice": {proven, proven}, "declared beside proven": {declaredPlacement, proven}}
	for _, v := range []string{PlacementDeclared, "", "ES-TREE", "es-tree "} {
		x := proven
		x.Value = v
		cases["value "+v] = []Fact{x}
	}
	for _, s := range []string{StatusConfigured, StatusUnavailable, StatusFailed, ""} {
		x := proven
		x.Status = s
		cases["status "+s] = []Fact{x}
	}
	for _, src := range []string{"shim:/es", "", "es"} {
		x := proven
		x.Source = src
		cases["source "+src] = []Fact{x}
	}
	for name, rows := range cases {
		if SignerPeerPlacementProven(rows) {
			t.Errorf("%s: %+v must not prove placement", name, rows)
		}
	}
}

// The declared row moves no verifier row: a darwin receipt carrying it is
// judged exactly as one without it, and it proves no placement.
func TestDeclaredSignerPeerCreditsNothing(t *testing.T) {
	without := newDarwin(t)
	with := newDarwin(t)
	with.lb.Readback = append(with.lb.Readback, declaredPlacement)
	with.sign(t)
	a, b := Verify(without.in, without.p), Verify(with.in, with.p)
	if a.Credited || b.Credited || !reflect.DeepEqual(a.Failed, b.Failed) {
		t.Fatalf("the declared row changed the verdict: without %v %+v, with %v %+v", a.Credited, a.Failed, b.Credited, b.Failed)
	}
	if SignerPeerPlacementProven(with.lb.Readback) {
		t.Fatal("a declared placement is never proven")
	}
}
