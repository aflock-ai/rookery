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
	"testing"

	"github.com/sigstore/fulcio/pkg/certificate"
)

const (
	nodeTestTenant = "3f2a1b4c-5d6e-4f70-8a9b-0c1d2e3f4a5b"
	nodeTestNode   = "3899be69-d857-54c8-b425-a73f8e79b34e"
	nodeTestAgent  = "7b10c2d3-e4f5-4a6b-8c7d-9e0f1a2b3c4d"
	nodeTestBase   = "spiffe://platform.example/tenant/" + nodeTestTenant + "/"
)

var agentExt = certificate.Extensions{Issuer: "https://platform.example/fulcio/oidc/agent"}

// TestLeafNodeIsNeverIssuance: a platform node leaf is PrincipalNode, and a
// timestamped node leaf under the pinned anchor is still not issuance
// (AlpsCeiling.node_never_alps1). The agent leaf beside it is unchanged.
func TestLeafNodeIsNeverIssuance(t *testing.T) {
	node := LeafFromCertificate(tenantLeaf(t, agentExt, []string{nodeTestBase + "node/" + nodeTestNode}, nil))
	if node.Principal != PrincipalNode {
		t.Fatalf("node leaf principal %q, want %q", node.Principal, PrincipalNode)
	}
	if (Observations{Principal: node.Principal, ChainsToPlatformAnchor: true}).principalIssued() {
		t.Fatal("a node leaf under the platform anchor counted as issuance")
	}
	agent := LeafFromCertificate(tenantLeaf(t, agentExt, []string{nodeTestBase + "agent/" + nodeTestAgent}, nil))
	if agent.Principal != PrincipalAgent {
		t.Fatalf("agent leaf principal %q, want %q", agent.Principal, PrincipalAgent)
	}
	if !(Observations{Principal: agent.Principal, ChainsToPlatformAnchor: true}).principalIssued() {
		t.Fatal("an agent leaf under the platform anchor stopped counting as issuance")
	}
}

// TestLeafNodeLookalikeIsNeverAnAgent enumerates what a certificate holder
// controls around the node shape. None of these is the exact node ID, and
// every one must land on PrincipalUnknown: falling through to PrincipalAgent
// would let a malformed node URI lift the ALPS 1 ceiling (FAIL_OPEN).
func TestLeafNodeLookalikeIsNeverAnAgent(t *testing.T) {
	exact := nodeTestBase + "node/" + nodeTestNode
	for name, uris := range map[string][]string{
		"trailing slash":        {exact + "/"},
		"extra segment":         {exact + "/x"},
		"uppercase segment":     {nodeTestBase + "NODE/" + nodeTestNode},
		"percent-encoded":       {nodeTestBase + "nod%65/" + nodeTestNode},
		"double percent-encode": {nodeTestBase + "nod%2565/" + nodeTestNode},
		"dot segment":           {nodeTestBase + "./node/" + nodeTestNode},
		"uppercase uuid":        {nodeTestBase + "node/3899BE69-D857-54C8-B425-A73F8E79B34E"},
		"glob node":             {nodeTestBase + "node/*"},
		"node not a uuid":       {nodeTestBase + "node/abc"},
		"nil node uuid":         {nodeTestBase + "node/00000000-0000-0000-0000-000000000000"},
		"empty node segment":    {nodeTestBase + "node/"},
		"bare node":             {nodeTestBase + "node"},
		"tenant not a uuid":     {"spiffe://platform.example/tenant/acme/node/" + nodeTestNode},
		"uppercase tenant word": {"spiffe://platform.example/TENANT/" + nodeTestTenant + "/node/" + nodeTestNode},
		"encoded slash":         {nodeTestBase + "node%2F" + nodeTestNode},
		"no tenant":             {"spiffe://platform.example/node/" + nodeTestNode},
		// #14691 round 1: cleaning erases the node prefix and leaves an exact
		// agent path. As written it is a node-shaped SAN, so it is refused.
		"dot-dot back to an agent":         {exact + "/../../agent/" + nodeTestAgent},
		"encoded dot-dot back to an agent": {exact + "/%2E%2E/%2E%2E/agent/" + nodeTestAgent},
		// #14691 round 2: dot then dot-dot, so neither the raw nor the
		// cleaned path alone shows the node prefix.
		"dot, node, dot-dot back to an agent": {nodeTestBase + "./node/" + nodeTestNode + "/../../agent/" + nodeTestAgent},
		"node beside an agent":                {exact, nodeTestBase + "agent/" + nodeTestAgent},
		"agent beside a node":                 {nodeTestBase + "agent/" + nodeTestAgent, exact},
	} {
		t.Run(name, func(t *testing.T) {
			got := LeafFromCertificate(tenantLeaf(t, agentExt, uris, nil)).Principal
			if got != PrincipalUnknown {
				t.Fatalf("%v classified %q, want %q", uris, got, PrincipalUnknown)
			}
		})
	}
	// Paths outside the tenant/<x>/node skeleton that merely contain the word
	// are not nodes, and keep today's classification.
	for _, uri := range []string{
		nodeTestBase + "workload/github/nodejs-node", // percent-encoded forms are outside the grammar: TestSPIFFEGrammarValueSpace
		nodeTestBase + "workload/node",
		nodeTestBase + "agent/" + nodeTestAgent + "/node",
	} {
		if got := LeafFromCertificate(tenantLeaf(t, agentExt, []string{uri}, nil)).Principal; got != PrincipalAgent {
			t.Fatalf("%q classified %q, want %q", uri, got, PrincipalAgent)
		}
	}
	// An exact node ID beside an email is two principals, never a node.
	if got := LeafFromCertificate(tenantLeaf(t, agentExt, []string{exact}, []string{"a@example.com"})).Principal; got != PrincipalUnknown {
		t.Fatalf("node ID beside an email classified %q, want %q", got, PrincipalUnknown)
	}
}

// TestLeafDotSegmentIsNeverAnAgent: a SPIFFE URI with a dot segment is not a
// SPIFFE ID (SPIFFE-ID §2.2), so it is never promoted to an agent, whatever it
// resolves to and whether or not a node prefix appears anywhere in it. This
// closes the whole class of #14691 rounds 1 and 2, not the two cases found.
func TestLeafDotSegmentIsNeverAnAgent(t *testing.T) {
	agent := nodeTestBase + "agent/" + nodeTestAgent
	for _, uri := range []string{
		nodeTestBase + "./agent/" + nodeTestAgent,
		nodeTestBase + "x/../agent/" + nodeTestAgent,
		nodeTestBase + "%2E/agent/" + nodeTestAgent,
		nodeTestBase + "%252E%252E/x/agent/" + nodeTestAgent,
		agent + "/.",
	} {
		if got := LeafFromCertificate(tenantLeaf(t, agentExt, []string{uri}, nil)).Principal; got != PrincipalUnknown {
			t.Errorf("%q classified %q, want %q", uri, got, PrincipalUnknown)
		}
	}
	if got := LeafFromCertificate(tenantLeaf(t, agentExt, []string{agent}, nil)).Principal; got != PrincipalAgent {
		t.Fatalf("the plain agent ID classified %q, want %q", got, PrincipalAgent)
	}
}

func TestPrincipalLabelNamesTheNode(t *testing.T) {
	if got := principalLabel(PrincipalNode); got == principalLabel(PrincipalUnknown) || got == principalLabel(PrincipalAgent) {
		t.Fatalf("PrincipalNode has no label of its own: %q", got)
	}
}
