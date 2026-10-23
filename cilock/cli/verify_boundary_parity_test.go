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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/gitoid"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/attestation/standards/boundaryjudge"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/stretchr/testify/require"
)

var paritySigner = boundaryjudge.Signer{SAN: "platform-signer@platform.example", Issuer: "https://platform.example/fulcio/oidc"}

// parityEvidence is one collection, its receipt and its registration as the
// stored bytes a verifier reads, signed under one anchor with TSA tokens.
type parityEvidence struct {
	collection, receipt, registration []byte
	receiptGitoid                     string
	leaf                              *x509.Certificate
	anchor                            []*x509.Certificate
	tsv                               []timestamp.TimestampVerifier
	now                               time.Time
}

func gitoidOf(t *testing.T, raw []byte) string {
	t.Helper()
	g, err := gitoid.New(bytes.NewReader(raw), gitoid.WithSha256(), gitoid.WithContentLength(int64(len(raw))))
	require.NoError(t, err)
	return g.String()
}

func signRaw(t *testing.T, payload []byte, s cryptoutil.Signer, at time.Time) []byte {
	t.Helper()
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload), dsse.SignWithSigners(s),
		dsse.SignWithTimestampers(timestamp.FakeTimestamper{T: at}))
	require.NoError(t, err)
	raw, err := json.Marshal(env)
	require.NoError(t, err)
	return raw
}

// newParityEvidence builds A1's credited vector as stored envelopes: the
// receipt re-signed by the node key, the registration signed by the platform
// signer, the collection signed by an agent leaf naming the receipt.
func newParityEvidence(t *testing.T, mut ...func(*nodeevidence.LaunchBoundary)) parityEvidence {
	t.Helper()
	caKey, ca := mintBoundaryCert(t, nil, nil, func(c *x509.Certificate) {
		c.IsCA, c.KeyUsage, c.ExtKeyUsage = true, x509.KeyUsageCertSign, nil
		c.NotBefore, c.NotAfter = vectorCollectionTime.Add(-72*time.Hour), vectorCollectionTime.Add(72*time.Hour)
	})
	leafKey, leaf := mintBoundaryCert(t, ca, caKey, agentLeafShape(vectorTenant))
	bc := vectorBoundary(t, spkiOf(t, leaf), mut...)
	reg := bc.ev.registration

	receipt := signRaw(t, bc.ev.receipt.Envelope.Payload, cryptoutil.NewECDSASigner(vectorKey(t), crypto.SHA256), bc.ev.receipt.TimestampedAt)

	pred, err := json.Marshal(reg.Predicate)
	require.NoError(t, err)
	subjects := map[string]cryptoutil.DigestSet{}
	for name, d := range reg.Subjects {
		subjects[name] = cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: d}
	}
	st, err := intoto.NewStatement(nodeevidence.RegistrationPredicateType, pred, subjects)
	require.NoError(t, err)
	payload, err := json.Marshal(st)
	require.NoError(t, err)
	platformKey, platformLeaf := mintBoundaryCert(t, ca, caKey, func(c *x509.Certificate) {
		c.EmailAddresses = []string{paritySigner.SAN}
		exts, err := certificate.Extensions{Issuer: paritySigner.Issuer}.Render()
		require.NoError(t, err)
		c.ExtraExtensions = exts
		c.NotBefore, c.NotAfter = reg.TimestampedAt.Add(-time.Minute), reg.TimestampedAt.Add(time.Minute)
	})
	registration := signRaw(t, payload, x509Signer(t, platformKey, platformLeaf, ca), reg.TimestampedAt)

	rgid := gitoidOf(t, receipt)
	st, err = intoto.NewStatement("https://aflock.ai/attestation-collection/v0.1", []byte(`{"name":"build"}`), map[string]cryptoutil.DigestSet{
		"product":                         {cryptoutil.DigestValue{Hash: crypto.SHA256}: strings.Repeat("1", 64)},
		nodeevidence.SubjectLaunchReceipt: {cryptoutil.DigestValue{Hash: crypto.SHA256, GitOID: true}: rgid},
	})
	require.NoError(t, err)
	payload, err = json.Marshal(st)
	require.NoError(t, err)
	collection := signRaw(t, payload, x509Signer(t, leafKey, leaf, ca), vectorCollectionTime)

	return parityEvidence{
		collection: collection, receipt: receipt, registration: registration, receiptGitoid: rgid,
		leaf: leaf, anchor: []*x509.Certificate{ca},
		tsv: []timestamp.TimestampVerifier{
			timestamp.FakeTimestamper{T: vectorCollectionTime},
			timestamp.FakeTimestamper{T: bc.ev.receipt.TimestampedAt},
			timestamp.FakeTimestamper{T: reg.TimestampedAt},
		},
		now: bc.now,
	}
}

func x509Signer(t *testing.T, key *ecdsa.PrivateKey, cert, root *x509.Certificate) cryptoutil.Signer {
	t.Helper()
	s, err := cryptoutil.NewX509Signer(cryptoutil.NewECDSASigner(key, crypto.SHA256), cert, nil, []*x509.Certificate{root})
	require.NoError(t, err)
	return s
}

// Receipt and LiveRegistration serve the stored bytes, as the platform does.
func (p parityEvidence) Receipt(_ context.Context, tenant, g string) ([]byte, bool, error) {
	return p.receipt, g == p.receiptGitoid && tenant == vectorTenant, nil
}

func (p parityEvidence) LiveRegistration(_ context.Context, tenant, _ string) ([]byte, bool, error) {
	return p.registration, tenant == vectorTenant, nil
}

// cliJudgement is what `cilock verify` derives through its platform path
// (F2'), given the collection policy verification passed.
func (p parityEvidence) cliJudgement(t *testing.T) (standards.ALPSLevel, *standards.BoundaryReport) {
	t.Helper()
	pb := &platformBoundary{
		ctx: context.Background(),
		download: func(ctx context.Context, g string) ([]byte, error) {
			raw, _, err := p.Receipt(ctx, vectorTenant, g)
			return raw, err
		},
		registration: func(ctx context.Context, tenant, key string) ([]byte, int, error) {
			raw, found, err := p.LiveRegistration(ctx, tenant, key)
			if !found {
				return nil, http.StatusNotFound, err
			}
			return raw, http.StatusOK, err
		},
		anchor: p.anchor, tsv: p.tsv,
	}
	pb.signer.SAN, pb.signer.Issuer = paritySigner.SAN, paritySigner.Issuer
	var env dsse.Envelope
	require.NoError(t, json.Unmarshal(p.collection, &env))
	var st intoto.Statement
	require.NoError(t, json.Unmarshal(env.Payload, &st))
	v := collectionVerifier(t, p.leaf, p.anchor[0])
	kid, err := v.KeyID()
	require.NoError(t, err)
	cvr := source.CollectionVerificationResult{ValidFunctionaries: []cryptoutil.Verifier{v},
		VerifiedTimestampsByKeyID: map[string][]time.Time{kid: {vectorCollectionTime}}}
	cvr.Reference, cvr.Statement = "collection.json", st
	bc := &boundaryContext{platform: pb, gitoids: map[string]string{"collection.json": "gitoid:blob:sha256:" + gitoidOf(t, p.collection)}, now: p.now}
	_, alps, ok := verifyObservationsWith(map[string]policy.StepResult{"build": {Passed: []policy.PassedCollection{{Collection: cvr}}}}, p.anchor, bc)
	require.True(t, ok)
	return standards.DeriveALPS(alps.ALPSEvidence()), alps.Boundary
}

// The platform's attestation page and `cilock verify` derive the same level
// and the same B1-B9 report from the same stored bytes (judge#15296): the
// page judges with boundaryjudge.JudgeCollection, the CLI with its own
// verification and platform fetch, and both must agree.
func TestServerAndCLIDeriveTheSameLevel(t *testing.T) {
	sharedUID := func(lb *nodeevidence.LaunchBoundary) { lb.Coverage.SameUIDOutsideUnit = "present" }
	for name, tc := range map[string]struct {
		mut      []func(*nodeevidence.LaunchBoundary)
		level    standards.ALPSLevel
		credited bool
		failed   string
	}{
		"credited (P1)":   {nil, standards.ALPS2, true, ""},
		"shared uid (N2)": {[]func(*nodeevidence.LaunchBoundary){sharedUID}, standards.ALPS1, false, "B9"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newParityEvidence(t, tc.mut...)
			cliLevel, cliRep := p.cliJudgement(t)
			j, err := boundaryjudge.JudgeCollection(context.Background(), p.collection, p, p.anchor, paritySigner, p.tsv, p.now)
			require.NoError(t, err)

			require.Equal(t, tc.level, cliLevel, "cli: %+v", cliRep.Failed)
			require.Equal(t, cliLevel, j.Level)
			require.Equal(t, cliRep, j.Boundary, "the same report, field for field")
			require.Equal(t, tc.credited, j.Boundary.Credited)
			for _, f := range j.Boundary.Failed {
				require.Equal(t, tc.failed, f.Check)
			}
			require.Equal(t, "gitoid:blob:sha256:"+p.receiptGitoid, j.Boundary.Receipt.Gitoid)
			require.Equal(t, "gitoid:blob:sha256:"+gitoidOf(t, p.registration), j.Boundary.Registration.Gitoid)
		})
	}
}
