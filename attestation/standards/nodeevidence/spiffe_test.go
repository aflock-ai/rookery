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
	"net/url"
	"strings"
	"testing"
)

// TestNodeUUIDIsRFC9562Version5 pins the derivation to a vector computed
// independently (Python's uuid.uuid5), so a refactor cannot silently
// re-number every node.
func TestNodeUUIDIsRFC9562Version5(t *testing.T) {
	got, err := NodeUUID(testTenant, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	if want := "3899be69-d857-54c8-b425-a73f8e79b34e"; got != want {
		t.Fatalf("NodeUUID = %q, want %q", got, want)
	}
	other, err := NodeUUID("4f2a1b4c-5d6e-4f70-8a9b-0c1d2e3f4a5b", strings.Repeat("ab", 32))
	if err != nil || other == got {
		t.Fatalf("the same EK in another tenant must be another node: %q %v", other, err)
	}
	if _, err := NodeSPIFFEID(testTD, testTenant, got); err != nil {
		t.Fatalf("NodeUUID output is not a valid node segment: %v", err)
	}
}

// TestNodeSEUUIDIsRFC9562Version5: an App-Attested node is named by its own
// key under "node-se:", pinned to Python's uuid.uuid5 like NodeUUID, and the
// same digest names a different node than it would as an EK.
func TestNodeSEUUIDIsRFC9562Version5(t *testing.T) {
	got, err := NodeSEUUID(testTenant, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	if want := "fc307875-9520-549e-8281-eb99d8fde08d"; got != want {
		t.Fatalf("NodeSEUUID = %q, want %q", got, want)
	}
	if ek, _ := NodeUUID(testTenant, strings.Repeat("ab", 32)); ek == got {
		t.Fatal("the node-se: and node-ek: name spaces collide")
	}
	if u, err := NodeSEUUID(testTenant, strings.Repeat("AB", 32)); err == nil {
		t.Fatalf("NodeSEUUID accepted an upper-case digest as %q", u)
	}
}

func TestNodeUUIDRefusesBadInputs(t *testing.T) {
	for name, in := range map[string][2]string{
		"nil tenant":       {"00000000-0000-0000-0000-000000000000", strings.Repeat("ab", 32)},
		"upper tenant":     {"3F2A1B4C-5D6E-4F70-8A9B-0C1D2E3F4A5B", strings.Repeat("ab", 32)},
		"short digest":     {testTenant, strings.Repeat("ab", 31)},
		"uppercase digest": {testTenant, strings.Repeat("AB", 32)},
		"empty digest":     {testTenant, ""},
	} {
		if u, err := NodeUUID(in[0], in[1]); err == nil {
			t.Errorf("%s: NodeUUID accepted %v as %q", name, in, u)
		}
	}
}

const (
	testTD     = "agents.testifysec.dev"
	testTenant = "3f2a1b4c-5d6e-4f70-8a9b-0c1d2e3f4a5b"
	testNode   = "a94e0b1c-2d3e-4f50-9a6b-7c8d9e0f1a2b"
)

func TestNodeSPIFFEIDRoundTrip(t *testing.T) {
	id, err := NodeSPIFFEID(testTD, testTenant, testNode)
	if err != nil {
		t.Fatal(err)
	}
	want := "spiffe://" + testTD + "/tenant/" + testTenant + "/node/" + testNode
	if id != want {
		t.Fatalf("NodeSPIFFEID = %q, want %q", id, want)
	}
	td, tenant, node, ok := ParseNodeSPIFFEID(id)
	if !ok || td != testTD || tenant != testTenant || node != testNode {
		t.Fatalf("ParseNodeSPIFFEID(%q) = %q %q %q %v", id, td, tenant, node, ok)
	}
}

func TestNodeSPIFFEIDRefusesBadParts(t *testing.T) {
	for name, in := range map[string][3]string{
		"empty trust domain": {"", testTenant, testNode},
		"nil tenant":         {testTD, "00000000-0000-0000-0000-000000000000", testNode},
		"nil node":           {testTD, testTenant, "00000000-0000-0000-0000-000000000000"},
		"uppercase tenant":   {testTD, "3F2A1B4C-5D6E-4F70-8A9B-0C1D2E3F4A5B", testNode},
		"not a uuid":         {testTD, testTenant, "node-1"},
		"slash in domain":    {"a/b", testTenant, testNode},
		"uppercase domain":   {"Agents.example", testTenant, testNode},
	} {
		if id, err := NodeSPIFFEID(in[0], in[1], in[2]); err == nil {
			t.Errorf("%s: NodeSPIFFEID accepted %v as %q", name, in, id)
		}
	}
}

// TestParseNodeSPIFFEIDIsExact enumerates the shapes a node parser must not
// admit: every one of them either names an agent, is not the one shape
// NodeSPIFFEID renders, or would let a glob or a case fold stand in for an id.
func TestParseNodeSPIFFEIDIsExact(t *testing.T) {
	base := "spiffe://" + testTD + "/tenant/" + testTenant + "/"
	for _, in := range []string{
		"",
		base + "agent/" + testNode,
		base + "node/" + testNode + "/",
		base + "node/" + testNode + "/extra",
		base + "node/*",
		base + "node/",
		base + "Node/" + testNode,
		base + "node/A94E0B1C-2D3E-4F50-9A6B-7C8D9E0F1A2B",
		base + "node/00000000-0000-0000-0000-000000000000",
		"SPIFFE://" + testTD + "/tenant/" + testTenant + "/node/" + testNode,
		"spiffe://" + testTD + "/tenant/*/node/" + testNode,
		"spiffe://" + testTD + "/tenant/00000000-0000-0000-0000-000000000000/node/" + testNode,
		"spiffe:///tenant/" + testTenant + "/node/" + testNode,
		"https://" + testTD + "/tenant/" + testTenant + "/node/" + testNode,
		"spiffe://" + testTD + "/x/tenant/" + testTenant + "/node/" + testNode,
		"spiffe://" + testTD + "/spire/agent/tpm_devid/0123abcd",
		" spiffe://" + testTD + "/tenant/" + testTenant + "/node/" + testNode,
	} {
		if _, _, _, ok := ParseNodeSPIFFEID(in); ok {
			t.Errorf("ParseNodeSPIFFEID admitted %q", in)
		}
	}
}

// TestLooksLikeNodeIsBroad: the detector must flag every disguise of a node
// segment, so a classifier that asks it first can never read one as an agent,
// and must not flag an ordinary agent ID.
func TestLooksLikeNodeIsBroad(t *testing.T) {
	base := "spiffe://" + testTD + "/tenant/" + testTenant + "/"
	for _, in := range []string{
		base + "node/" + testNode,
		base + "NODE/" + testNode,
		base + "nod%65/" + testNode,
		base + "nod%2565/" + testNode,
		base + "./node/" + testNode,
		base + "node/" + testNode + "/",
		"spiffe://" + testTD + "/node",
		// Normalisation must not erase the prefix (#14691 round 1): this
		// cleans to an agent path, and is a node-shaped SAN as written.
		base + "node/" + testNode + "/../../agent/" + testNode,
		base + "node/" + testNode + "/%2E%2E/%2E%2E/agent/" + testNode,
		base + "x/../node/" + testNode,
		// #14691 round 2: a "." keeps the raw skeleton from forming and a
		// later ".." erases the resolved one; the walk sees it in between.
		base + "./node/" + testNode + "/../../agent/" + testNode,
		base + "%2E/node/" + testNode + "/%2E%2E/%2E%2E/agent/" + testNode,
		base + "./././node/" + testNode + "/../../../agent/" + testNode,
		"spiffe://" + testTD + "/./node/" + testNode + "/../tenant/" + testTenant + "/agent/" + testNode,
		"spiffe://" + testTD + "//tenant//" + testTenant + "//node//" + testNode,
	} {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if !LooksLikeNode(u) {
			t.Errorf("LooksLikeNode(%q) = false", in)
		}
	}
	for _, in := range []string{
		base + "agent/" + testNode,
		"spiffe://" + testTD + "/nodes/x",
		"spiffe://" + testTD + "/anode",
		// A workload whose repository is called node is not a node.
		base + "workload/github/nodejs%2Fnode",
		base + "workload/github/node",
		base + "agent/node",
	} {
		u, _ := url.Parse(in)
		if LooksLikeNode(u) {
			t.Errorf("LooksLikeNode(%q) = true", in)
		}
	}
	if LooksLikeNode(nil) {
		t.Error("LooksLikeNode(nil) = true")
	}
}
