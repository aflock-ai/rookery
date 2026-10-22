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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/gitoid"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/stretchr/testify/require"
)

const fetchNodeKey = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

// fetchedReceipt is a receipt envelope naming fetchNodeKey, its exact bytes
// and their bare-hex gitoid.
func fetchedReceipt(t *testing.T) ([]byte, string) {
	t.Helper()
	st, err := intoto.NewStatement(nodeevidence.BoundaryPredicateType, []byte(`{}`), map[string]cryptoutil.DigestSet{
		nodeevidence.SubjectNodeKey: {cryptoutil.DigestValue{Hash: crypto.SHA256}: fetchNodeKey},
	})
	require.NoError(t, err)
	payload, err := json.Marshal(st)
	require.NoError(t, err)
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload), dsse.SignWithSigners(cryptoutil.NewECDSASigner(vectorKey(t), crypto.SHA256)))
	require.NoError(t, err)
	raw, err := json.Marshal(env)
	require.NoError(t, err)
	g, err := gitoid.New(bytes.NewReader(raw), gitoid.WithSha256(), gitoid.WithContentLength(int64(len(raw))))
	require.NoError(t, err)
	return raw, g.String()
}

type fetchCalls struct{ downloads, registrations int }

func fakePlatform(t *testing.T, receipt []byte, regStatus int, regErr error, calls *fetchCalls) *platformBoundary {
	t.Helper()
	regBody, err := json.Marshal(dsse.Envelope{PayloadType: intoto.PayloadType, Payload: []byte("{}")})
	require.NoError(t, err)
	return &platformBoundary{
		ctx: context.Background(),
		download: func(context.Context, string) ([]byte, error) {
			calls.downloads++
			return receipt, nil
		},
		registration: func(_ context.Context, tenant, key string) ([]byte, int, error) {
			calls.registrations++
			require.Equal(t, vectorTenant, tenant, "the collection leaf's tenant")
			require.Equal(t, fetchNodeKey, key, "the receipt's node key")
			return regBody, regStatus, regErr
		},
	}
}

// Guard 1: the fetched bytes must be the receipt the collection names. Any
// other bytes are dropped before anything in them is read.
func TestPlatformBoundaryUsesOnlyTheNamedReceipt(t *testing.T) {
	raw, gid := fetchedReceipt(t)
	var calls fetchCalls
	pb := fakePlatform(t, raw, http.StatusOK, nil, &calls)

	ev := pb.evidence([]string{gid}, vectorTenant)
	require.Equal(t, gid, ev.receipt.Gitoid)
	require.NotEmpty(t, ev.receipt.Envelope.Payload)
	require.Equal(t, nodeevidence.RevocationActive, ev.registration.Revocation, "a 200 is the platform serving it as live")

	other := strings.Repeat("c", 64)
	ev = pb.evidence([]string{other}, vectorTenant)
	require.Empty(t, ev.receipt.Envelope.Payload, "bytes that hash to another gitoid are not this receipt")
	require.Empty(t, ev.receipt.Gitoid)
	require.Equal(t, 1, calls.registrations, "nothing in the wrong bytes was used to look up a registration")

	before := calls.downloads
	pb.evidence([]string{gid}, vectorTenant)
	require.Equal(t, before, calls.downloads, "one fetch per receipt and tenant")
}

// Guard 2: a registration the platform did not serve is never active.
func TestPlatformBoundaryNeverReadsAFailureAsActive(t *testing.T) {
	raw, gid := fetchedReceipt(t)
	for name, tc := range map[string]struct {
		status int
		err    error
	}{
		"network error": {0, errors.New("connection refused")},
		"server error":  {http.StatusServiceUnavailable, nil},
		"not found":     {http.StatusNotFound, nil},
		"unauthorized":  {http.StatusUnauthorized, nil},
		"redirect":      {http.StatusFound, nil},
		"bad request":   {http.StatusBadRequest, nil},
	} {
		t.Run(name, func(t *testing.T) {
			var calls fetchCalls
			ev := fakePlatform(t, raw, tc.status, tc.err, &calls).evidence([]string{gid}, vectorTenant)
			require.Equal(t, 1, calls.registrations)
			require.Equal(t, nodeevidence.RevocationUnknown, ev.registration.Revocation)
			require.False(t, ev.registration.SignerChainsToAnchor)
			require.Empty(t, ev.regGitoid)
		})
	}
}

// A collection that does not name exactly one well-formed receipt, or whose
// leaf names no tenant, fetches nothing.
func TestPlatformBoundaryFetchesNothingWithoutOneReceipt(t *testing.T) {
	raw, gid := fetchedReceipt(t)
	for name, tc := range map[string]struct {
		receipts []string
		tenant   string
	}{
		"no receipt":     {nil, vectorTenant},
		"two receipts":   {[]string{gid, gid}, vectorTenant},
		"not a gitoid":   {[]string{"x"}, vectorTenant},
		"no leaf tenant": {[]string{gid}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var calls fetchCalls
			ev := fakePlatform(t, raw, http.StatusOK, nil, &calls).evidence(tc.receipts, tc.tenant)
			require.Zero(t, calls.downloads)
			require.Equal(t, nodeevidence.RevocationUnknown, ev.registration.Revocation)
		})
	}
}

// The GET goes out as the caller's own session with the tenant and key in
// the query, follows no redirect, and passes the platform's status through.
// That B's session naming A's tenant is answered like an unregistered key
// is the platform's (TestGETNodeRegistration_TenantScoped in judge-api).
func TestNodeRegistrationGET(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/node/registration", r.URL.Path)
		require.Equal(t, "Bearer sess", r.Header.Get("Authorization"))
		if r.URL.Query().Get("tenant_id") != vectorTenant {
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
			return
		}
		require.Equal(t, fetchNodeKey, r.URL.Query().Get("key_sha256"))
		_, _ = w.Write([]byte(`{"payloadType":"x"}`))
	}))
	defer srv.Close()
	get := nodeRegistrationGET(srv.URL, "sess")
	body, status, err := get(context.Background(), vectorTenant, fetchNodeKey)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	require.JSONEq(t, `{"payloadType":"x"}`, string(body))

	_, status, err = get(context.Background(), "11111111-2222-4333-8444-555555555555", fetchNodeKey)
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, status, "a redirect is answered as a status, never followed")

	_, _, err = nodeRegistrationGET(srv.URL, "")(context.Background(), vectorTenant, fetchNodeKey)
	require.Error(t, err, "no session, no read")
}

// With no files, report judges each collection with the evidence fetched for
// the receipt it names; a registration the platform did not serve credits
// nothing.
func TestBoundaryReportJudgesWithFetchedEvidence(t *testing.T) {
	raw, gid := fetchedReceipt(t)
	var calls fetchCalls
	caKey, ca := mintBoundaryCA(t)
	_, leaf := mintBoundaryCert(t, ca, caKey, agentLeafShape(vectorTenant))
	bc := &boundaryContext{platform: fakePlatform(t, raw, http.StatusServiceUnavailable, nil, &calls), gitoids: map[string]string{}}
	require.True(t, bc.judges())
	rep := bc.report(collectionVerifier(t, leaf, ca), []time.Time{vectorCollectionTime}, "collection.json", receiptSubjects(gid))
	require.False(t, rep.Credited)
	require.Equal(t, "gitoid:blob:sha256:"+gid, rep.Receipt.Gitoid, "the receipt the collection named")
	require.Empty(t, rep.Registration.Gitoid)
	require.Contains(t, rep.Notes, "revocation_unchecked_offline")
	require.Equal(t, 1, calls.downloads)
}

// Without the experimental node gate, a platform or Archivista, verify
// fetches nothing.
func TestPlatformBoundaryIsExperimentalOnly(t *testing.T) {
	vo := options.VerifyOptions{PlatformURL: "https://platform.example"}
	t.Setenv("CILOCK_EXPERIMENTAL_NODE", "")
	require.Nil(t, platformBoundaryFor(context.Background(), vo, archivista.New("https://archivista.example"), nil, nil))
	t.Setenv("CILOCK_EXPERIMENTAL_NODE", "1")
	require.Nil(t, platformBoundaryFor(context.Background(), vo, nil, nil, nil), "no Archivista, no receipt")
	require.Nil(t, platformBoundaryFor(context.Background(), options.VerifyOptions{}, archivista.New("https://archivista.example"), nil, nil), "no platform")
	require.NotNil(t, platformBoundaryFor(context.Background(), vo, archivista.New("https://archivista.example"), nil, nil))
}
