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
	"net/url"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// TestSPIFFEGrammarValueSpace walks the value space of SPIFFE-ID §2.2 around
// the agent and node shapes, in ONE table, on both sides: the grammar check
// (nodeevidence.ValidSPIFFEID, with ParseNodeSPIFFEID) and the classifier that
// promotes a leaf (LeafFromCertificate). Every row outside the grammar must be
// refused by both: not valid, not a node, and never PrincipalAgent or
// PrincipalNode. Rows that already failed closed before #14691 round 3 stay in
// the table, so the whole space is pinned, not only the cases a review found.
func TestSPIFFEGrammarValueSpace(t *testing.T) {
	const td = "spiffe://platform.example"
	tenant := "/tenant/" + nodeTestTenant
	agent := td + tenant + "/agent/" + nodeTestAgent
	node := td + tenant + "/node/" + nodeTestNode

	valid := []struct {
		uri  string
		want string
	}{
		{agent, PrincipalAgent},
		{node, PrincipalNode},
	}
	for _, v := range valid {
		u, err := url.Parse(v.uri)
		if err != nil || !nodeevidence.ValidSPIFFEID(u) {
			t.Fatalf("control %q: parse %v, valid %v", v.uri, err, err == nil && nodeevidence.ValidSPIFFEID(u))
		}
		if got := LeafFromCertificate(tenantLeaf(t, agentExt, []string{v.uri}, nil)).Principal; got != v.want {
			t.Fatalf("control %q classified %q, want %q", v.uri, got, v.want)
		}
	}

	invalid := map[string]string{
		// percent-encoding of every kind
		"encoded dot-dot lower":    td + tenant + "/node/" + nodeTestNode + "/%2e%2e/%2e%2e/agent/" + nodeTestAgent,
		"encoded dot-dot upper":    td + tenant + "/node/" + nodeTestNode + "/%2E%2E/%2E%2E/agent/" + nodeTestAgent,
		"encoded dot in agent":     td + tenant + "/%2E/agent/" + nodeTestAgent,
		"encoded letter":           td + tenant + "/%61gent/" + nodeTestAgent,
		"encoded letter upper hex": td + tenant + "/%41gent/" + nodeTestAgent,
		"encoded slash":            td + tenant + "/agent%2F" + nodeTestAgent,
		"encoded slash lower hex":  td + tenant + "/agent%2f" + nodeTestAgent,
		"double encoding":          td + tenant + "/%252E%252E/agent/" + nodeTestAgent,
		"encoded node letter":      td + tenant + "/nod%65/" + nodeTestNode,
		"encoded space":            td + tenant + "/agent/%20" + nodeTestAgent,
		// dot segments, raw
		"dot segment":               td + tenant + "/./agent/" + nodeTestAgent,
		"dot-dot segment":           td + tenant + "/x/../agent/" + nodeTestAgent,
		"dot then dot-dot to agent": td + tenant + "/./node/" + nodeTestNode + "/../../agent/" + nodeTestAgent,
		"trailing dot":              agent + "/.",
		// empty segments and trailing slash
		"double slash":         td + tenant + "//agent/" + nodeTestAgent,
		"leading double slash": td + "/" + tenant + "/agent/" + nodeTestAgent,
		"trailing slash":       agent + "/",
		"trailing slash node":  node + "/",
		"no path":              td,
		"root path":            td + "/",
		// non-ASCII and lookalikes
		"unicode one dot leader": td + tenant + "/\u2024/agent/" + nodeTestAgent,
		"fullwidth dot":          td + tenant + "/\uff0e\uff0e/agent/" + nodeTestAgent,
		"cyrillic a in agent":    td + tenant + "/\u0430gent/" + nodeTestAgent,
		"non-ascii in node":      td + tenant + "/n\u00f6de/" + nodeTestNode,
		"zero-width space":       td + tenant + "/agent/\u200b" + nodeTestAgent,
		// trust domain, query, fragment, port, userinfo
		"uppercase trust domain": "spiffe://Platform.example" + tenant + "/agent/" + nodeTestAgent,
		"port":                   "spiffe://platform.example:443" + tenant + "/agent/" + nodeTestAgent,
		"userinfo":               "spiffe://u@platform.example" + tenant + "/agent/" + nodeTestAgent,
		"query":                  agent + "?x=1",
		"empty query":            agent + "?",
		"fragment":               agent + "#f",
		"segment with space":     td + tenant + "/agent/a b",
		"segment with plus":      td + tenant + "/agent/a+b",
		"segment with tilde":     td + tenant + "/agent/a~b",
	}
	for name, uri := range invalid {
		t.Run(name, func(t *testing.T) {
			u, err := url.Parse(uri)
			if err != nil {
				// url.Parse refusing it is a refusal; x509 would not carry it.
				return
			}
			if nodeevidence.ValidSPIFFEID(u) {
				t.Errorf("ValidSPIFFEID(%q) = true", uri)
			}
			if _, _, _, ok := nodeevidence.ParseNodeSPIFFEID(uri); ok {
				t.Errorf("ParseNodeSPIFFEID(%q) admitted it", uri)
			}
			if _, _, _, ok := nodeevidence.ParseNodeSPIFFEID(u.String()); ok {
				t.Errorf("ParseNodeSPIFFEID(u.String() of %q) admitted it", uri)
			}
			got := LeafFromCertificate(tenantLeaf(t, agentExt, []string{uri}, nil)).Principal
			if got == PrincipalAgent || got == PrincipalNode {
				t.Errorf("%q classified %q; a URI outside the SPIFFE grammar is never promoted", uri, got)
			}
		})
	}
}
