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

package boundaryjudge

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/gitoid"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

const testTenant = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"

var now = time.Date(2026, 10, 20, 11, 30, 0, 0, time.UTC)

func agentLeaf(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	u, err := url.Parse("spiffe://platform.example/tenant/" + testTenant + "/agent/b21a1e5b-550d-4118-9f70-7bfda03e185b")
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), URIs: []*url.URL{u},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c
}

func signedStatement(t *testing.T, predicateType string, subjects map[string]string) []byte {
	t.Helper()
	st := intoto.Statement{Type: intoto.StatementType, PredicateType: predicateType, Predicate: json.RawMessage(`{}`)}
	names := make([]string, 0, len(subjects))
	for n := range subjects {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		st.Subject = append(st.Subject, intoto.Subject{Name: n, Digest: map[string]string{"sha256": subjects[n]}})
	}
	payload, err := json.Marshal(st)
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload), dsse.SignWithSigners(cryptoutil.NewECDSASigner(key, crypto.SHA256)))
	require.NoError(t, err)
	raw, err := json.Marshal(env)
	require.NoError(t, err)
	return raw
}

func gitoidHex(t *testing.T, raw []byte) string {
	t.Helper()
	g, err := gitoid.New(bytes.NewReader(raw), gitoid.WithSha256(), gitoid.WithContentLength(int64(len(raw))))
	require.NoError(t, err)
	return strings.TrimPrefix(g.URI(), gitoidPrefix)
}

// No evidence is never credit: a collection whose receipt and registration
// could not be established fails the checks that read them, and the report
// says revocation was never checked.
func TestNoEvidenceIsNeverCredit(t *testing.T) {
	leaf := agentLeaf(t)
	rep := Report(Collection{Leaf: leaf, Times: []time.Time{now}}, NoEvidence(), now)
	require.False(t, rep.Credited)
	require.NotEmpty(t, rep.Failed)
	failed := map[string]bool{}
	for _, f := range rep.Failed {
		failed[f.Check] = true
	}
	require.True(t, failed[string(nodeevidence.CheckReceiptSignature)] || failed[string(nodeevidence.CheckRegistration)],
		"an absent receipt and registration fail B1 or B2: %+v", rep.Failed)
	require.Contains(t, rep.Notes, "revocation_unchecked_offline")
	spki, err := nodeevidence.SPKIDigest(leaf.PublicKey)
	require.NoError(t, err)
	require.Equal(t, spki, rep.Collection.LeafSPKISHA256)
	require.Empty(t, rep.Receipt.Gitoid)
	require.Empty(t, rep.Registration.Gitoid)
}

// The receipt is used only when its bytes are the receipt the collection
// names; any other bytes give no evidence, and no node key to look up.
func TestReceiptIsOnlyTheNamedBytes(t *testing.T) {
	nodeKey := strings.Repeat("d", 64)
	raw := signedStatement(t, nodeevidence.BoundaryV6PredicateType, map[string]string{
		nodeevidence.SubjectNodeKey: nodeKey, nodeevidence.SubjectSessionKey: strings.Repeat("e", 64),
	})
	want := gitoidHex(t, raw)

	ev, key := Receipt(context.Background(), want, raw, nil)
	require.Equal(t, nodeKey, key)
	require.Equal(t, want, ev.Receipt.Gitoid)
	require.Equal(t, gitoidPrefix+want, ev.ReceiptGitoid)
	require.NotEmpty(t, ev.Receipt.Envelope.Payload)
	require.True(t, ev.Receipt.TimestampedAt.IsZero(), "no TSA verifier, no time")
	require.Equal(t, nodeevidence.RevocationUnknown, ev.Registration.Revocation)

	for name, tc := range map[string]struct {
		want string
		raw  []byte
	}{
		"bytes that hash to another gitoid": {strings.Repeat("c", 64), raw},
		"a name that is not a gitoid":       {"not-a-gitoid", raw},
		"uppercase hex":                     {strings.ToUpper(want), raw},
		"bytes that do not decode":          {gitoidHex(t, []byte("{")), []byte("{")},
		"oversized bytes":                   {want, append(append([]byte{}, raw...), bytes.Repeat([]byte(" "), MaxEnvelope)...)},
	} {
		ev, key := Receipt(context.Background(), tc.want, tc.raw, nil)
		require.Empty(t, key, name)
		require.Empty(t, ev.Receipt.Envelope.Payload, name)
		require.Empty(t, ev.ReceiptGitoid, name)
		require.Equal(t, nodeevidence.RevocationUnknown, ev.Registration.Revocation, name)
	}

	// A receipt naming its node key twice names none.
	twice := signedStatement(t, nodeevidence.BoundaryV6PredicateType, nil)
	var env dsse.Envelope
	require.NoError(t, json.Unmarshal(twice, &env))
	st := intoto.Statement{Type: intoto.StatementType, PredicateType: nodeevidence.BoundaryV6PredicateType, Predicate: json.RawMessage(`{}`),
		Subject: []intoto.Subject{
			{Name: nodeevidence.SubjectNodeKey, Digest: map[string]string{"sha256": nodeKey}},
			{Name: nodeevidence.SubjectNodeKey, Digest: map[string]string{"sha256": strings.Repeat("f", 64)}},
		}}
	env.Payload, _ = json.Marshal(st)
	twice, _ = json.Marshal(env)
	_, key = Receipt(context.Background(), gitoidHex(t, twice), twice, nil)
	require.Empty(t, key)
}

// Only a registration the platform served counts as live, and one that does
// not verify under the anchor and the published signer is no registration.
func TestLiveRegistration(t *testing.T) {
	ev := NoEvidence()
	LiveRegistration(&ev, []byte("not json"), nil, Signer{}, nil)
	require.Equal(t, nodeevidence.RevocationUnknown, ev.Registration.Revocation, "bytes that do not decode are not a served registration")
	require.Empty(t, ev.RegistrationGitoid)

	raw := signedStatement(t, nodeevidence.RegistrationPredicateType, map[string]string{nodeevidence.SubjectNodeKey: strings.Repeat("d", 64)})
	LiveRegistration(&ev, raw, nil, Signer{SAN: "platform@example", Issuer: "https://issuer.example"}, nil)
	require.Equal(t, nodeevidence.RevocationActive, ev.Registration.Revocation)
	require.Equal(t, gitoidPrefix+gitoidHex(t, raw), ev.RegistrationGitoid)
	require.False(t, ev.Registration.SignerChainsToAnchor, "no anchor: nothing chains, B2 fails")
	require.Empty(t, ev.Registration.Subjects)
}

// The published set is the one compiled in, sorted, and nothing else.
func TestPublishedUnitTemplatesIsThePolicy(t *testing.T) {
	p := Policy(now)
	require.True(t, sort.StringsAreSorted(p.PublishedTemplates))
	require.Contains(t, p.PublishedTemplates, "4dae3c91a2aa51e50c16c28a66c13d56a62f3ab3d17e9a1b9fb23bca8a57c29d")
	for _, d := range p.PublishedTemplates {
		require.True(t, nodeevidence.IsPublishedUnitTemplate(d))
	}
	require.False(t, nodeevidence.IsPublishedUnitTemplate(strings.Repeat("0", 64)))
	require.Equal(t, now, p.Now)
	// Additive: the allowlist value every existing node carries stays
	// accepted beside the platform-verified NitroTPM value.
	require.ElementsMatch(t, []string{"manufacturer-chain", "tenant-ekpub-allowlist", "aws-ec2-ekpub-verified"}, p.AcceptedEKTrust)
	// The darwin box template and Seatbelt profile are both published (B4);
	// B3 still credits a v5 receipt only under a Mac-attested key.
	require.Equal(t, nodeevidence.PublishedPlistTemplates(), p.PublishedPlistTemplates)
	require.Equal(t, nodeevidence.PublishedSeatbeltProfiles(), p.PublishedSeatbeltProfiles)
	require.NotEmpty(t, p.PublishedPlistTemplates)
	require.NotEmpty(t, p.PublishedSeatbeltProfiles)
}

// Observe credits the boundary only with a report behind it that credited
// it, and never lends platform issuance to a leaf that does not chain.
func TestObserve(t *testing.T) {
	leaf := agentLeaf(t)
	x, err := cryptoutil.NewX509Verifier(leaf, nil, []*x509.Certificate{leaf}, now)
	require.NoError(t, err)

	var o standards.Observations
	Observe(&o, x, nil, nil, nil)
	require.True(t, o.Signed)
	require.False(t, o.Timestamped)
	require.False(t, o.ChainsToPlatformAnchor)
	require.False(t, o.BoundaryByObserver)
	require.Equal(t, standards.PrincipalAgent, o.Principal)

	Observe(&o, x, []time.Time{now}, nil, &standards.BoundaryReport{Credited: false})
	require.True(t, o.Timestamped)
	require.False(t, o.BoundaryByObserver)

	Observe(&o, x, []time.Time{now}, nil, &standards.BoundaryReport{Credited: true})
	require.True(t, o.BoundaryByObserver)
	require.Equal(t, standards.ALPS0, standards.DeriveALPS(o.ALPSEvidence()), "a credited boundary under a leaf that is not platform issued is never ALPS 2")
}
