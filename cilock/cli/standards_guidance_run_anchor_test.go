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

package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/attestation/workflow"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/sigstore/fulcio/pkg/certificate"
)

// noAnchor is the anchor of a machine with no stored pin.
func noAnchor() []*x509.Certificate { return nil }

// signedBy is a collection result with one signature per entry: the leaf, the
// intermediates it was issued through, and whether it carries a timestamp.
type sigSpec struct {
	leaf          *x509.Certificate
	intermediates []*x509.Certificate
	timestamped   bool
}

func signedBy(sigs ...sigSpec) []workflow.RunResult {
	var env dsse.Envelope
	for i, s := range sigs {
		sig := dsse.Signature{KeyID: "k" + string(rune('a'+i)), Signature: []byte("s")}
		if s.leaf != nil {
			sig.Certificate = pemOf(s.leaf)
		}
		for _, c := range s.intermediates {
			sig.Intermediates = append(sig.Intermediates, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
		}
		if s.timestamped {
			sig.Timestamps = []dsse.SignatureTimestamp{{Type: dsse.TimestampRFC3161, Data: []byte("t")}}
		}
		env.Signatures = append(env.Signatures, sig)
	}
	return []workflow.RunResult{{SignedEnvelope: env}}
}

// expiredLeafUnder is an agent code-signing leaf from ca whose validity ended.
func expiredLeafUnder(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse("spiffe://platform.example/tenant/t/agent/a")
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(99), NotBefore: time.Now().Add(-2 * time.Hour),
		NotAfter: time.Now().Add(-time.Hour), URIs: []*url.URL{u},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestRunALPS1FromPinnedAnchor is AlpsCeiling.alps1 on the run side (lane F0
// of docs/design/planned/alps2-linux-v5.md): the same rule verify applies,
// judged per signature from the leaf the run was just issued. ALPS-1 exactly
// when one signature names a non-human principal, its own leaf chains through
// its own intermediates to the pinned anchor, and that signature carries a
// timestamp.
func TestRunALPS1FromPinnedAnchor(t *testing.T) {
	platformCA, platformKey := testCA(t)
	publicCA, publicKey := testCA(t)
	anchor := []*x509.Certificate{platformCA}
	agentExt := certificate.Extensions{Issuer: "https://platform.example/fulcio/oidc/agent"}
	agentURI := "spiffe://platform.example/tenant/t/agent/a"
	ghExt := certificate.Extensions{Issuer: standards.GitHubActionsIssuer, RunnerEnvironment: "github-hosted"}

	agent, _ := certUnder(t, platformCA, platformKey, false, agentExt, nil, agentURI)
	gh, _ := certUnder(t, platformCA, platformKey, false, ghExt, nil)
	human, _ := certUnder(t, platformCA, platformKey, false, certificate.Extensions{Issuer: "https://platform.example/fulcio/oidc"}, []string{"dev@example.com"})
	agentPublic, _ := certUnder(t, publicCA, publicKey, false, agentExt, nil, agentURI)
	inter, interKey := certUnder(t, platformCA, platformKey, true, certificate.Extensions{}, nil)
	agentViaInter, _ := certUnder(t, inter, interKey, false, agentExt, nil, agentURI)
	expired := expiredLeafUnder(t, platformCA, platformKey)

	agentRun := options.RunSummary{Signer: "fulcio", AgentPrincipal: agentURI}
	cases := []struct {
		name    string
		summary options.RunSummary
		results []workflow.RunResult
		failed  bool
		anchor  []*x509.Certificate
		want    string
	}{
		{"enrolled agent under the anchor, timestamped", agentRun, signedBy(sigSpec{agent, nil, true}), false, anchor, "ALPS-1"},
		{"github workflow under the anchor, timestamped", options.RunSummary{Signer: "fulcio", WorkflowIdentity: true}, signedBy(sigSpec{gh, nil, true}), false, anchor, "ALPS-1"},
		{"agent through its own intermediate", agentRun, signedBy(sigSpec{agentViaInter, []*x509.Certificate{inter}, true}), false, anchor, "ALPS-1"},
		{"agent under the anchor, no timestamp", agentRun, signedBy(sigSpec{agent, nil, false}), false, anchor, "ALPS-0"},
		{"agent under another root", agentRun, signedBy(sigSpec{agentPublic, nil, true}), false, anchor, "ALPS-0"},
		{"a person under the anchor", options.RunSummary{Signer: "fulcio"}, signedBy(sigSpec{human, nil, true}), false, anchor, "ALPS-0"},
		{"no anchor", agentRun, signedBy(sigSpec{agent, nil, true}), false, nil, "ALPS-0"},
		{"anchor is another root", agentRun, signedBy(sigSpec{agent, nil, true}), false, []*x509.Certificate{publicCA}, "ALPS-0"},
		{"the intermediate alone is not an anchor", agentRun, signedBy(sigSpec{agentViaInter, []*x509.Certificate{inter}, true}), false,
			platformAnchorRoots(pemOf(inter)), "ALPS-0"},
		{"intermediate missing from the signature", agentRun, signedBy(sigSpec{agentViaInter, nil, true}), false, anchor, "ALPS-0"},
		{"expired leaf", agentRun, signedBy(sigSpec{expired, nil, true}), false, anchor, "ALPS-0"},
		// The run's confirmed agent identity names no leaf, so nothing chains.
		{"certificate-less signature under an agent run", agentRun, signedBy(sigSpec{nil, nil, true}), false, anchor, "ALPS-0"},
		// The timestamp covers the key's signature only.
		{"timestamp on another signer", agentRun, signedBy(sigSpec{agent, nil, false}, sigSpec{nil, nil, true}), false, anchor, "ALPS-0"},
		// An intermediate on one signature is not lent to another.
		{"intermediate on another signature", agentRun,
			signedBy(sigSpec{agentViaInter, nil, true}, sigSpec{agent, []*x509.Certificate{inter}, false}), false, anchor, "ALPS-0"},
		{"run failed", agentRun, signedBy(sigSpec{agent, nil, true}), true, anchor, "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, ao := runObservations(&c.summary, c.results, c.failed, envOf(nil), func() []*x509.Certificate { return c.anchor })
			g := standards.ComputeSplit(ao, ao, standards.ScopeRun, standards.AudienceHuman)
			if g.ALPS.Ceiling != c.want {
				t.Fatalf("ALPS ceiling %s, want %s (basis %q)", g.ALPS.Ceiling, c.want, g.ALPS.Basis)
			}
			if c.want == "ALPS-1" && !strings.Contains(g.ALPS.Basis, "chains to the pinned platform root") {
				t.Fatalf("ALPS-1 basis %q does not say the leaf chains to the pinned platform root", g.ALPS.Basis)
			}
		})
	}
}

// TestRunAnchorResolvedOnlyWhenItCanMatter: the anchor costs a discovery
// fetch, so a run whose signatures cannot reach ALPS-1 on any anchor (a key,
// a person, no timestamp, a failed run) never asks for it.
func TestRunAnchorResolvedOnlyWhenItCanMatter(t *testing.T) {
	platformCA, platformKey := testCA(t)
	agent, _ := certUnder(t, platformCA, platformKey, false, certificate.Extensions{Issuer: "https://p/oidc/agent"}, nil, "spiffe://p/tenant/t/agent/a")
	human, _ := certUnder(t, platformCA, platformKey, false, certificate.Extensions{Issuer: "https://p/oidc"}, []string{"dev@example.com"})
	cases := []struct {
		name    string
		results []workflow.RunResult
		failed  bool
		want    bool
	}{
		{"key signature", signedBy(sigSpec{nil, nil, true}), false, false},
		{"person", signedBy(sigSpec{human, nil, true}), false, false},
		{"agent, no timestamp", signedBy(sigSpec{agent, nil, false}), false, false},
		{"agent, run failed", signedBy(sigSpec{agent, nil, true}), true, false},
		{"no envelope", nil, false, false},
		{"agent, timestamped", signedBy(sigSpec{agent, nil, true}), false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			runObservations(&options.RunSummary{Signer: "fulcio"}, c.results, c.failed, envOf(nil),
				func() []*x509.Certificate { calls++; return nil })
			if (calls > 0) != c.want || calls > 1 {
				t.Fatalf("anchor resolved %d times, want resolved=%v at most once", calls, c.want)
			}
		})
	}
}

// TestAnchorFromPins: the run reads pins and never writes one. The discovery
// bundle is an anchor only when at least one pin is stored and every stored
// pin equals the bundle's digest. No pin, a mismatch, pins that disagree with
// each other, and an empty bundle all yield no anchor.
func TestAnchorFromPins(t *testing.T) {
	root, _ := testCA(t)
	other, _ := testCA(t)
	bundle := string(pemOf(root))
	sum := sha256.Sum256([]byte(bundle))
	pin := hex.EncodeToString(sum[:])
	otherSum := sha256.Sum256(pemOf(other))
	otherPin := hex.EncodeToString(otherSum[:])

	cases := []struct {
		name   string
		bundle string
		pins   []string
		want   bool
	}{
		{"human pin matches", bundle, []string{pin, ""}, true},
		{"agent pin matches", bundle, []string{"", pin}, true},
		{"both pins match", bundle, []string{pin, pin}, true},
		{"no pin stored", bundle, []string{"", ""}, false},
		{"no pins at all", bundle, nil, false},
		{"pin differs", bundle, []string{otherPin}, false},
		{"pins disagree", bundle, []string{pin, otherPin}, false},
		{"pin matches an empty bundle digest", "", []string{hex.EncodeToString(func() []byte { s := sha256.Sum256(nil); return s[:] }())}, false},
		{"pin in upper case", bundle, []string{strings.ToUpper(pin)}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := anchorFromPins(c.bundle, c.pins...)
			if (len(got) > 0) != c.want {
				t.Fatalf("anchor %v, want present=%v", got, c.want)
			}
			if c.want && !got[0].Equal(root) {
				t.Fatalf("anchor is not the bundle's root")
			}
		})
	}
}
