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

package policy

import (
	"encoding/json"
	"fmt"
	mrand "math/rand"
	"net/url"
	"strconv"
	"testing"

	"github.com/aflock-ai/rookery/attestation/spiffeid"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// formal:differential cilock-policy TestFormalDifferentialSLSAProvenance
//
// The SLSA provenance check (#9827) as the verifier applies it, against the
// Lean model (formal/cilock-policy, Slsa.lean) on the real source: every
// envelope is signed with dsse.Sign, certificates are leaves under test CAs
// that carry a Fulcio Build Signer URI extension and/or a URI SAN, tokens come
// from a real test TSA. The step requires one attestation (diffT0); the
// collection also carries one or two EXTRA attestations the step never asks
// for, some of them SLSA provenance v1, some of the pre-#9827 type, some of an
// unrelated type with a provenance-shaped body.
//
// What is held to the engine here and not by TestFormalDifferentialSLSABuilderIdentity
// (formal/ci-provenance): that the check runs on every attestation of a gated
// collection, with the type the attestation is recorded under; that its
// signers are the verifiers that matched THIS step's functionaries (an
// envelope signer that matches none backs nothing, and neither does a raw
// key); the node refusal (exact id, one URI SAN) and the invalid-URI refusal;
// and that a refused collection is no survivor.
//
// The builder classes the model reads are not hand copies: absent, malformed
// and ambiguous are constructed bodies whose class is the intent, and
// id / node / invalid are computed here from the engine's own url.Parse,
// spiffeid.LooksLikeNode and nodeevidence.ParseNodeSPIFFEID. The JSON walk
// itself is the other differential's.
//
// Not covered: externals (the model's extSlsaOk is proved and traced, not run
// against the engine: this harness has no external evidence arm), a builder id
// whose case fold differs between Go and Lean (non-ASCII), an id that
// url.URL.String() does not round-trip as a certificate URI.

const (
	slsaTypeV1     = "https://slsa.dev/provenance/v1"
	slsaTypeLegacy = "https://slsa.dev/provenance/v1.0"
	slsaTypeOther  = "https://example.com/other/v1"
)

const (
	slsaTenantUUID = "11111111-1111-4111-8111-111111111111"
	slsaNodeUUID   = "22222222-2222-4222-8222-222222222222"
)

// slsaBuilderOf classifies a builder.id the way the check does, with the
// engine's own functions.
func slsaBuilderOf(id string) *diffBuilder {
	u, err := url.Parse(id)
	if err != nil {
		return &diffBuilder{Kind: "invalid"}
	}
	if spiffeid.LooksLikeNode(u) {
		_, _, _, exact := nodeevidence.ParseNodeSPIFFEID(id)
		return &diffBuilder{Kind: "node", ID: id, Exact: exact}
	}
	return &diffBuilder{Kind: "id", ID: id}
}

type slsaSpec struct {
	name string
	raw  string
	b    *diffBuilder
}

func slsaBody(id string) string {
	b, _ := json.Marshal(id)
	return `{"buildDefinition":{"buildType":"b"},"runDetails":{"builder":{"id":` + string(b) + `}}}`
}

func slsaSpecs(t *testing.T, nodeID string) []slsaSpec {
	t.Helper()
	ids := []struct{ name, id string }{
		{"wf", provenanceWorkflowBuilderID},
		{"wf-upper", "https://GITHUB.com/aflock-ai/cilock-action/.GitHub/Workflows/provenance.yml@refs/tags/v1"},
		{"wf-other", "https://github.com/tenant/app/.github/workflows/ci.yml@refs/heads/main"},
		{"wf-ghe", "https://ghe.example.com/org/repo/.github/workflows/provenance.yml@refs/tags/v1"},
		{"inline", "https://aflock.ai/cilock/inline/github-actions@v1"},
		{"empty", ""},
		{"node", nodeID},
		{"node-extra-segment", nodeID + "/extra"},
		{"node-upper-scheme", "SPIFFE" + nodeID[len("spiffe"):]},
		{"invalid-uri", "https://github.com/a/b/.github/workflows/w.yml@refs/heads/%zz"},
		{"invalid-node", nodeID + "%zz"},
	}
	out := make([]slsaSpec, 0, len(ids)+8)
	for _, i := range ids {
		out = append(out, slsaSpec{name: i.name, raw: slsaBody(i.id), b: slsaBuilderOf(i.id)})
	}
	wf, _ := json.Marshal(provenanceWorkflowBuilderID)
	other, _ := json.Marshal("https://github.com/tenant/app/.github/workflows/ci.yml@refs/heads/main")
	out = append(out,
		slsaSpec{"absent", `{"buildDefinition":{"buildType":"b"}}`, &diffBuilder{Kind: "absent"}},
		slsaSpec{"null-rundetails", `{"runDetails":null}`, &diffBuilder{Kind: "absent"}},
		slsaSpec{"null-builder", `{"runDetails":{"builder":null}}`, &diffBuilder{Kind: "absent"}},
		slsaSpec{"builder-not-object", `{"runDetails":{"builder":"x"}}`, &diffBuilder{Kind: "malformed"}},
		slsaSpec{"id-not-string", `{"runDetails":{"builder":{"id":5}}}`, &diffBuilder{Kind: "malformed"}},
		slsaSpec{"body-not-object", `[]`, &diffBuilder{Kind: "malformed"}},
		slsaSpec{"id-and-ID", `{"runDetails":{"builder":{"id":` + string(wf) + `,"ID":` + string(other) + `}}}`, &diffBuilder{Kind: "ambiguous"}},
		slsaSpec{"rundetails-lowercase", `{"rundetails":{"builder":{"id":` + string(wf) + `}}}`, &diffBuilder{Kind: "ambiguous"}},
	)
	return out
}

// slsaSigner is one signature of a case.
type slsaSigner struct {
	name  string
	raw   bool
	cn    string
	uris  []string
	ext   string
	token int
}

func slsaSigners(nodeID string) []slsaSigner {
	wf, other := provenanceWorkflowBuilderID, "https://github.com/tenant/app/.github/workflows/ci.yml@refs/heads/main"
	wfUpper := "https://GITHUB.com/aflock-ai/cilock-action/.GitHub/Workflows/provenance.yml@refs/tags/v1"
	return []slsaSigner{
		{name: "ci-wf", cn: "builder", ext: wf, token: 5},
		{name: "ci-wf-upper", cn: "builder", ext: wfUpper, token: 5},
		{name: "ci-other", cn: "builder", ext: other, token: 5},
		{name: "ci-noext", cn: "builder", token: 5},
		{name: "stranger-wf", cn: "other", ext: wf, token: 5},
		{name: "node", cn: "builder", uris: []string{nodeID}, token: 5},
		{name: "node-two-uris", cn: "builder", uris: []string{nodeID, "https://example.com/second"}, token: 5},
		{name: "ci-ext-is-node", cn: "builder", ext: nodeID, token: 5},
		{name: "stranger-node", cn: "other", uris: []string{nodeID}, token: 5},
		{name: "raw", raw: true, token: 5},
	}
}

// slsaCase builds one case: a policy with one step, the cert functionary
// (common name builder, any URI SAN, root r0) and the raw key functionary
// when rawFunc, and one envelope whose collection carries the required
// attestor plus the extras.
func slsaCase(keys diffKeys, name string, sigs []slsaSigner, rawFunc bool, extras []diffAttestor) diffCase {
	k, seed := keys.ids[0], hex64(0xaa)
	fs := []diffFunctionary{{CC: &diffCC{CN: "builder", URIs: []string{"*"}, Roots: []string{"r0"}}}}
	if rawFunc {
		fs = append(fs, diffFunctionary{KeyID: k})
	}
	var dsigs []diffSig
	for i, sg := range sigs {
		var toks []diffToken
		if sg.token != 0 {
			toks = []diffToken{{TSA: "t0", OK: true, Time: sg.token}}
		}
		if sg.raw {
			dsigs = append(dsigs, diffSig{Key: k, OK: true, Tokens: toks})
			continue
		}
		c := &diffCert{KeyID: fmt.Sprintf("x509-%s-%d", name, i), Issuer: "r0", CN: sg.cn, URIs: sg.uris,
			BuildSignerURI: sg.ext, NotBefore: 0, NotAfter: 1000}
		c.ChainsTo = diffChainsTo(c)
		dsigs = append(dsigs, diffSig{OK: true, Cert: c, Tokens: toks})
	}
	return diffCase{
		Name: name, Hardening: "enforce",
		Policy: diffPolicy{Expires: 1000, Keys: []string{k}, Roots: []string{"r0", "r1"}, TSAs: []string{"t0"}, Steps: []diffStep{{
			Name: "s0", Functionaries: fs, Atts: []diffAtt{{Type: diffT0}}, ArtifactsFrom: []string{}, AttestationsFrom: []string{},
		}}},
		Options: diffOptions{Now: 10, Seeds: []string{seed}, TypeEqv: diffTypeEqv()},
		Evidence: []diffEnvelope{{
			Ref: "r", Name: "s0", Subjects: []diffSubject{{Name: "x", Alg: "sha256", Value: seed}},
			Attestors: append([]diffAttestor{{Type: diffT0}}, extras...), Materials: [][]interface{}{}, Products: [][]interface{}{},
			Inline: true, Sigs: dsigs,
		}},
	}
}

func slsaExtra(typ string, sp slsaSpec) diffAttestor {
	return diffAttestor{Type: typ, Body: 9, Raw: sp.raw, Builder: sp.b}
}

func TestFormalDifferentialSLSAProvenance(t *testing.T) {
	n, seed := *formalDiffN, *formalDiffSeed
	keys := newDiffKeys(t, 3)
	w := newDiffRealWorld(t, keys)
	r := mrand.New(mrand.NewSource(seed))

	nodeID, err := nodeevidence.NodeSPIFFEID("judge.example", slsaTenantUUID, slsaNodeUUID)
	if err != nil {
		t.Fatal(err)
	}
	specs := slsaSpecs(t, nodeID)
	signers := slsaSigners(nodeID)
	byName := map[string]slsaSpec{}
	for _, sp := range specs {
		byName[sp.name] = sp
	}
	sig := map[string]slsaSigner{}
	for _, sg := range signers {
		sig[sg.name] = sg
	}
	types := []string{slsaTypeV1, slsaTypeLegacy, slsaTypeOther}

	var cases []diffCase
	grid := 0
	// Grid: every builder shape x type x one-signer-or-pair shape.
	shapes := [][]string{
		{"ci-wf"}, {"ci-other"}, {"ci-noext"}, {"stranger-wf"}, {"node"}, {"node-two-uris"}, {"ci-ext-is-node"},
		{"stranger-node"}, {"raw"}, {"ci-other", "stranger-wf"}, {"ci-wf", "ci-other"}, {"ci-other", "node"},
	}
	for _, sp := range specs {
		for _, typ := range types {
			for _, sh := range shapes {
				var sgs []slsaSigner
				raw := false
				for _, nm := range sh {
					sgs = append(sgs, sig[nm])
					raw = raw || sig[nm].raw
				}
				nm := fmt.Sprintf("grid-%s-%s-%v", sp.name, typ[len("https://"):], sh)
				cases = append(cases, slsaCase(keys, nm, sgs, raw, []diffAttestor{slsaExtra(typ, sp)}))
				grid++
			}
		}
	}
	// Random: one to three signers (a raw key trusted when drawn), one or two
	// extras with their own type and builder.
	for i := 0; i < n; i++ {
		sgs := make([]slsaSigner, 0, 3)
		raw := false
		for range 1 + r.Intn(3) {
			sg := signers[r.Intn(len(signers))]
			sgs = append(sgs, sg)
			raw = raw || sg.raw
		}
		extras := make([]diffAttestor, 0, 2)
		for range 1 + r.Intn(2) {
			typ := types[r.Intn(len(types))]
			if r.Intn(2) == 0 {
				typ = slsaTypeV1
			}
			extras = append(extras, slsaExtra(typ, specs[r.Intn(len(specs))]))
		}
		cases = append(cases, slsaCase(keys, fmt.Sprintf("rand-%d", i), sgs, raw, extras))
	}

	// Pinned verdicts: the intent, independent of the model.
	pin := func(name string, sgs []string, typ string, spec string) string {
		ss := make([]slsaSigner, 0, len(sgs))
		raw := false
		for _, nm := range sgs {
			ss = append(ss, sig[nm])
			raw = raw || sig[nm].raw
		}
		cases = append(cases, slsaCase(keys, name, ss, raw, []diffAttestor{slsaExtra(typ, byName[spec])}))
		return name
	}
	pinned := map[string]bool{
		// The workflow identity is the matched signer's Build Signer URI.
		pin("pin-backed", []string{"ci-wf"}, slsaTypeV1, "wf"): true,
		// ... another workflow's, none, or an unmatched certificate's is not.
		pin("pin-other-workflow", []string{"ci-other"}, slsaTypeV1, "wf"):            false,
		pin("pin-no-extension", []string{"ci-noext"}, slsaTypeV1, "wf"):              false,
		pin("pin-stranger-backs-nothing", []string{"stranger-wf"}, slsaTypeV1, "wf"): false,
		// A raw key never backs a claim; a body with no claim needs no backing.
		pin("pin-raw-key-claim", []string{"raw"}, slsaTypeV1, "wf"):        false,
		pin("pin-raw-key-no-claim", []string{"raw"}, slsaTypeV1, "absent"): true,
		// The legacy type is refused, backed or not; another type is not read.
		pin("pin-legacy", []string{"ci-wf"}, slsaTypeLegacy, "wf"):              false,
		pin("pin-other-type-unread", []string{"ci-other"}, slsaTypeOther, "wf"): true,
		// Unreadable and ambiguous bodies are refused whatever signs them.
		pin("pin-malformed", []string{"ci-wf"}, slsaTypeV1, "id-not-string"): false,
		pin("pin-ambiguous", []string{"ci-wf"}, slsaTypeV1, "id-and-ID"):     false,
		pin("pin-invalid-uri", []string{"ci-wf"}, slsaTypeV1, "invalid-uri"): false,
		// A node id: exact, one URI SAN.
		pin("pin-node-backed", []string{"node"}, slsaTypeV1, "node"):                      true,
		pin("pin-node-two-uris", []string{"node-two-uris"}, slsaTypeV1, "node"):           false,
		pin("pin-node-ext-not-san", []string{"ci-ext-is-node"}, slsaTypeV1, "node"):       false,
		pin("pin-node-stranger", []string{"stranger-node"}, slsaTypeV1, "node"):           false,
		pin("pin-node-extra-segment", []string{"node"}, slsaTypeV1, "node-extra-segment"): false,
		// Case fold of the workflow path, as the Fulcio extension spells it.
		pin("pin-upper-id-exact-ext", []string{"ci-wf-upper"}, slsaTypeV1, "wf-upper"): true,
		pin("pin-upper-id-other-ext", []string{"ci-wf"}, slsaTypeV1, "wf-upper"):       false,
	}

	lean := diffLeanVerdicts(t, cases, "--fix9813")
	seen := map[string]bool{}
	mismatches, passes, provCases, provPass, provRefused := 0, 0, 0, 0, 0
	goVerdicts := make([]bool, len(cases))
	for i, c := range cases {
		batch, streamed := w.diffRealVerdicts(t, c)
		goVerdicts[i] = batch
		if batch != streamed {
			t.Errorf("%s: real batch arm %v, real streamed arm %v", c.Name, batch, streamed)
		}
		if batch {
			passes++
		}
		if lean[i] != strconv.FormatBool(batch) {
			mismatches++
			js, _ := json.Marshal(c)
			t.Errorf("%s: real source Go %v, Lean %s\n%s", c.Name, batch, lean[i], js)
		}
		for _, a := range c.Evidence[0].Attestors[1:] {
			if a.Type == slsaTypeV1 || a.Type == slsaTypeLegacy {
				provCases++
				if batch {
					provPass++
				} else {
					provRefused++
				}
				break
			}
		}
		if want, ok := pinned[c.Name]; ok {
			seen[c.Name] = true
			if batch != want {
				t.Errorf("%s: real source Go %v, pinned intent %v", c.Name, batch, want)
			}
		}
	}
	for name := range pinned {
		if !seen[name] {
			t.Errorf("pinned case %s was not generated", name)
		}
	}
	// Sensitivity: the model with the check switched off must disagree with the
	// engine somewhere, or a zero mismatch count says nothing about the check.
	off := false
	stripped := make([]diffCase, len(cases))
	copy(stripped, cases)
	for i := range stripped {
		stripped[i].Options.SLSA = &off
	}
	blind := diffLeanVerdicts(t, stripped, "--fix9813")
	blindDiffers, refusedByCheck, passedWithCheck := 0, 0, 0
	for i := range cases {
		if blind[i] != strconv.FormatBool(goVerdicts[i]) {
			blindDiffers++
		}
		// The check only refuses.
		switch {
		case blind[i] == "false" && lean[i] == "true":
			t.Errorf("%s: passes with the check on and fails with it off", cases[i].Name)
		case blind[i] == "true" && lean[i] == "false":
			refusedByCheck++
		case blind[i] == "true" && lean[i] == "true":
			passedWithCheck++
		}
	}
	if blindDiffers == 0 {
		t.Errorf("a model without the provenance check agrees with the engine on every case: the harness cannot see the check")
	}
	if provPass == 0 || provRefused == 0 || passes == 0 {
		t.Errorf("degenerate case mix: %d provenance cases admitted, %d refused, %d passes", provPass, provRefused, passes)
	}
	t.Logf("SLSA provenance differential: %d cases (%d grid over %d builder shapes x %d types x %d signer shapes, %d random, %d pinned; seed %d), "+
		"%d Go passes, %d mismatches with the model; %d cases carry provenance or legacy provenance (%d admitted, %d refused); "+
		"%d refused only by the check, %d pass with it; %d on which a model without the check disagrees with the engine",
		len(cases), grid, len(specs), len(types), len(shapes), n, len(pinned), seed, passes, mismatches, provCases, provPass, provRefused,
		refusedByCheck, passedWithCheck, blindDiffers)
}
