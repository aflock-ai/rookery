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
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/stretchr/testify/require"
)

// vectorKey is the vectors' deterministic node key (vectors.json "about").
func vectorKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	sum := sha256.Sum256([]byte("nodeevidence-test-node"))
	n := new(big.Int).Sub(elliptic.P256().Params().N, big.NewInt(1))
	d := new(big.Int).Add(new(big.Int).Mod(new(big.Int).SetBytes(sum[:]), n), big.NewInt(1))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), d.FillBytes(make([]byte, 32)))
	require.NoError(t, err)
	return k
}

// vectorBoundary is A1's credited vector with its session key rebound to
// sessionSPKI: the receipt re-signed by the node key, the registration as
// the vector states it (its signature is registrationFacts' concern).
func vectorBoundary(t *testing.T, sessionSPKI string, mut ...func(*nodeevidence.LaunchBoundary)) *boundaryContext {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "attestation", "standards", "nodeevidence", "testdata", "vectors.json"))
	require.NoError(t, err)
	var f struct {
		Base struct {
			Inputs struct {
				Receipt struct {
					Statement     map[string]any `json:"statement"`
					TimestampedAt time.Time      `json:"timestamped_at"`
				} `json:"receipt"`
				Registration nodeevidence.RegistrationFacts `json:"registration"`
			} `json:"inputs"`
			Policy nodeevidence.Policy `json:"policy"`
		} `json:"base"`
	}
	require.NoError(t, json.Unmarshal(raw, &f))
	st := f.Base.Inputs.Receipt.Statement
	st["subject"].([]any)[0].(map[string]any)["digest"].(map[string]any)["sha256"] = sessionSPKI
	// The vectors publish a placeholder template; verify publishes the real one.
	var lb nodeevidence.LaunchBoundary
	b, err := json.Marshal(st["predicate"])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &lb))
	lb.Session.KeySHA256 = sessionSPKI
	lb.Session.Principal = vectorAgentURI // what agentLeafShape issues
	lb.Profile.TemplateSHA256 = nodeunit.TemplateSHA256()
	// B5 credits only systemd node masks until the rows can prove the
	// template's fresh /run tmpfs (F1d): put host /run there, masked.
	for i, r := range lb.Mounts.Agent {
		if r.Point == "/run" {
			lb.Mounts.Agent[i] = nodeevidence.AgentMount{ID: r.ID, Parent: r.Parent, Dev: "0:29", Root: "/", Point: "/run"}
			for j, p := range []string{"/run/user", "/run/dbus", "/run/systemd", "/run/docker.sock", "/run/containerd", "/run/podman"} {
				lb.Mounts.Agent = append(lb.Mounts.Agent, nodeevidence.AgentMount{ID: 800 + j, Parent: r.ID, Dev: "0:29", Root: "/systemd/inaccessible/dir", Point: p})
			}
		}
	}
	for _, m := range mut {
		m(&lb)
	}
	lb.Profile.BoundarySHA256, err = nodeevidence.BoundaryDigest(lb.Profile)
	require.NoError(t, err)
	st["predicate"] = lb
	// lb is the v4 view (the base's v6 F1d members fell away in the decode,
	// and /run is node-masked above), so the statement is the v4 it now is.
	st["predicateType"] = nodeevidence.BoundaryPredicateType
	payload, err := json.Marshal(st)
	require.NoError(t, err)
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload),
		dsse.SignWithSigners(cryptoutil.NewECDSASigner(vectorKey(t), crypto.SHA256)))
	require.NoError(t, err)
	return &boundaryContext{
		ev: &boundaryEvidence{
			receipt: nodeevidence.ReceiptFacts{Envelope: env, TimestampedAt: f.Base.Inputs.Receipt.TimestampedAt,
				Gitoid: vectorReceiptGitoid},
			registration:  f.Base.Inputs.Registration,
			receiptGitoid: "gitoid:blob:sha256:" + vectorReceiptGitoid,
			regGitoid:     "gitoid:blob:sha256:" + strings.Repeat("b", 64),
		},
		gitoids: map[string]string{"collection.json": "gitoid:blob:sha256:" + strings.Repeat("c", 64)},
		now:     f.Base.Policy.Now,
	}
}

var vectorReceiptGitoid = strings.Repeat("a", 64)

// vectorAgentURI is the SPIFFE ID agentLeafShape puts in a leaf.
const vectorAgentURI = "spiffe://platform.testifysec.com/tenant/" + vectorTenant + "/agent/b21a1e5b-550d-4118-9f70-7bfda03e185b"

// receiptSubjects are a node-signed collection's subjects: one naming the
// vector receipt.
func receiptSubjects(gitoids ...string) []intoto.Subject {
	if gitoids == nil {
		gitoids = []string{vectorReceiptGitoid}
	}
	out := make([]intoto.Subject, 0, 1+len(gitoids))
	out = append(out, intoto.Subject{Name: "product", Digest: map[string]string{"sha256": strings.Repeat("1", 64)}})
	for _, g := range gitoids {
		out = append(out, intoto.Subject{Name: nodeevidence.SubjectLaunchReceipt, Digest: map[string]string{nodeevidence.LaunchReceiptDigest: g}})
	}
	return out
}

func spkiOf(t *testing.T, c *x509.Certificate) string {
	t.Helper()
	d, err := nodeevidence.SPKIDigest(c.PublicKey)
	require.NoError(t, err)
	return d
}

func collectionVerifier(t *testing.T, leaf, root *x509.Certificate) *cryptoutil.X509Verifier {
	t.Helper()
	v, err := cryptoutil.NewX509Verifier(leaf, nil, []*x509.Certificate{root}, vectorCollectionTime)
	require.NoError(t, err)
	return v
}

func failedChecks(failed []string) string { return strings.Join(failed, ",") }

func TestBoundaryReportCreditsTheBoundCollection(t *testing.T) {
	caKey, ca := mintBoundaryCA(t)
	_, leaf := mintBoundaryCert(t, ca, caKey, agentLeafShape(vectorTenant))
	bc := vectorBoundary(t, spkiOf(t, leaf))
	rep := bc.report(collectionVerifier(t, leaf, ca), []time.Time{vectorCollectionTime}, "collection.json", receiptSubjects())
	got := make([]string, 0, len(rep.Failed))
	for _, f := range rep.Failed {
		got = append(got, f.Check+": "+f.Reason)
	}
	require.True(t, rep.Credited, "failed: %s", failedChecks(got))
	require.Equal(t, "gitoid:blob:sha256:"+strings.Repeat("c", 64), rep.Collection.Gitoid)
	require.Equal(t, spkiOf(t, leaf), rep.Collection.LeafSPKISHA256)
	require.Equal(t, bc.ev.receiptGitoid, rep.Receipt.Gitoid)
	require.Equal(t, bc.ev.regGitoid, rep.Registration.Gitoid)
	require.Empty(t, rep.Notes)

	// Read from files, revocation is unknown: reported, never credited.
	bc.ev.registration.Revocation = nodeevidence.RevocationUnknown
	rep = bc.report(collectionVerifier(t, leaf, ca), []time.Time{vectorCollectionTime}, "collection.json", receiptSubjects())
	require.False(t, rep.Credited)
	require.Equal(t, []string{"revocation_unchecked_offline"}, rep.Notes)
}

// A v3 registration names an EK only for a TPM node. One without it (an
// Apple-shaped statement, which no B3 row credits, or a hostile one) is
// judged and refused, never a panic, and the report claims no EK comparand.
func TestBoundaryReportRegistrationWithoutAnEK(t *testing.T) {
	caKey, ca := mintBoundaryCA(t)
	_, leaf := mintBoundaryCert(t, ca, caKey, agentLeafShape(vectorTenant))
	bc := vectorBoundary(t, spkiOf(t, leaf))
	reg := &bc.ev.registration.Predicate
	reg.AK, reg.EK, reg.Key.TPMName, reg.Key.Attributes = nil, nil, "", nil
	reg.AttestationFormat, reg.ProofKeyBinding, reg.Custody = nodeevidence.FormatAppleAppAttest, nodeevidence.BindingAppAttest, nodeevidence.CustodySEAppAttest
	reg.Apple = &nodeevidence.AppleAttest{AppID: "BV6FQB74F8.com.testifysec.cilock-enclave", Environment: "production",
		AppAttestKeyID: strings.Repeat("e", 64), AttestationSHA256: strings.Repeat("f", 64), VerifiedAt: reg.Challenge.ActivatedAt.Add(-time.Minute)}
	rep := bc.report(collectionVerifier(t, leaf, ca), []time.Time{vectorCollectionTime}, "collection.json", receiptSubjects())
	require.False(t, rep.Credited)
	require.Empty(t, rep.EKTrust)
	require.Empty(t, rep.EKComparand)
	checks := make([]string, 0, len(rep.Failed))
	for _, f := range rep.Failed {
		checks = append(checks, f.Check)
	}
	require.Contains(t, checks, "B3")
}

// The open-source cilock has no vendor rows, so a registration in a vendor
// format (the TestifySec enterprise MDA format here) is judged and refused
// with the verifier it needs: no panic, no credit.
func TestBoundaryReportVendorFormatNeedsItsVerifier(t *testing.T) {
	caKey, ca := mintBoundaryCA(t)
	_, leaf := mintBoundaryCert(t, ca, caKey, agentLeafShape(vectorTenant))
	bc := vectorBoundary(t, spkiOf(t, leaf))
	reg := &bc.ev.registration.Predicate
	reg.AttestationFormat, reg.Custody = "x-testifysec-apple-mda", "x-testifysec-se-mda"
	rep := bc.report(collectionVerifier(t, leaf, ca), []time.Time{vectorCollectionTime}, "collection.json", receiptSubjects())
	require.False(t, rep.Credited)
	reasons := make([]string, 0, len(rep.Failed))
	for _, f := range rep.Failed {
		reasons = append(reasons, f.Check+": "+f.Reason)
	}
	require.Contains(t, strings.Join(reasons, "\n"), "B3: vendor-format-unverified: x-testifysec-apple-mda needs the TestifySec enterprise verifier")
}

// The refusals the plan names: a genuine receipt whose session key is not
// the one that signed this collection (B7), and a collection from a tenant
// other than the node's (B2).
func TestBoundaryReportRefuses(t *testing.T) {
	caKey, ca := mintBoundaryCA(t)
	_, bound := mintBoundaryCert(t, ca, caKey, agentLeafShape(vectorTenant))
	_, other := mintBoundaryCert(t, ca, caKey, agentLeafShape(vectorTenant))
	_, foreign := mintBoundaryCert(t, ca, caKey, agentLeafShape("11111111-2222-4333-8444-555555555555"))
	_, twoURIs := mintBoundaryCert(t, ca, caKey, func(c *x509.Certificate) {
		agentLeafShape(vectorTenant)(c)
		c.URIs = append(c.URIs, c.URIs[0])
	})
	_, otherAgent := mintBoundaryCert(t, ca, caKey, func(c *x509.Certificate) {
		u, _ := url.Parse("spiffe://platform.testifysec.com/tenant/" + vectorTenant + "/agent/00000000-0000-4000-8000-000000000000")
		c.URIs = []*url.URL{u}
	})
	at := []time.Time{vectorCollectionTime}
	for _, tc := range []struct {
		name     string
		leaf     *x509.Certificate
		bound    *x509.Certificate
		times    []time.Time
		subjects []intoto.Subject
		want     string
	}{
		{"receipt session key is not the collection's key", other, bound, at, nil, "B7"},
		{"collection from another tenant", foreign, foreign, at, nil, "B2"},
		{"leaf names two identities", twoURIs, twoURIs, at, nil, "B2"},
		{"collection not timestamped", bound, bound, nil, nil, "B7"},
		{"collection timestamped after its leaf expired", bound, bound, []time.Time{vectorCollectionTime.Add(6 * time.Minute)}, nil, "B7"},
		// B7d and B7e: the principal and the receipt the node signed for.
		{"leaf names another agent than the receipt's principal", otherAgent, otherAgent, at, nil, "B7"},
		{"collection names no launch receipt", bound, bound, at, receiptSubjects()[:1], "B7"},
		{"collection names another launch's receipt", bound, bound, at, receiptSubjects(strings.Repeat("b", 64)), "B7"},
		{"collection names the receipt twice", bound, bound, at, receiptSubjects(vectorReceiptGitoid, vectorReceiptGitoid), "B7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bc := vectorBoundary(t, spkiOf(t, tc.bound))
			subjects := tc.subjects
			if subjects == nil {
				subjects = receiptSubjects()
			}
			rep := bc.report(collectionVerifier(t, tc.leaf, ca), tc.times, "collection.json", subjects)
			require.False(t, rep.Credited)
			var checks []string
			for _, f := range rep.Failed {
				checks = append(checks, f.Check)
			}
			require.Contains(t, checks, tc.want)
		})
	}
}

// A collection is named by the bytes that were read, never by its name: a
// file called <64 hex> reports its contents' gitoid, and an unrecorded
// reference, hex or not, reports none.
func TestCollectionGitoid(t *testing.T) {
	hexName := strings.Repeat("f", 64)
	contents := "gitoid:blob:sha256:" + strings.Repeat("e", 64)
	bc := &boundaryContext{gitoids: map[string]string{"a.json": contents, hexName: contents}}
	require.Equal(t, contents, bc.collectionGitoid(hexName))
	require.Equal(t, contents, bc.collectionGitoid("a.json"))
	require.Empty(t, bc.collectionGitoid(strings.Repeat("d", 64)))
	require.Empty(t, bc.collectionGitoid("unknown.json"))
}

// launch-boundary/v2: a #! agent states its interpreter chain, each one
// measured like the agent; an unmeasured interpreter fails B6.
func TestBoundaryReportReadsTheInterpreterChain(t *testing.T) {
	caKey, ca := mintBoundaryCA(t)
	_, leaf := mintBoundaryCert(t, ca, caKey, agentLeafShape(vectorTenant))
	chain := func(source string) func(*nodeevidence.LaunchBoundary) {
		return func(lb *nodeevidence.LaunchBoundary) {
			lb.Agent.Interpreters = []nodeevidence.Interpreter{
				{Path: "/usr/bin/env", SHA256: strings.Repeat("8", 64), Source: nodeevidence.SourceShimMeasured},
				{Path: "/usr/bin/node", SHA256: strings.Repeat("9", 64), Source: source},
			}
		}
	}
	rep := vectorBoundary(t, spkiOf(t, leaf), chain(nodeevidence.SourceShimMeasured)).
		report(collectionVerifier(t, leaf, ca), []time.Time{vectorCollectionTime}, "collection.json", receiptSubjects())
	require.True(t, rep.Credited, "%+v", rep.Failed)

	rep = vectorBoundary(t, spkiOf(t, leaf), chain("self-reported")).
		report(collectionVerifier(t, leaf, ca), []time.Time{vectorCollectionTime}, "collection.json", receiptSubjects())
	require.False(t, rep.Credited)
	require.Equal(t, "B6", rep.Failed[0].Check)
}
