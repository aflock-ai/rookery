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

// jade:ring local

package nodesigner

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

const principal = "spiffe://td/tenant/t/agent/a"

// issueLeaf certifies key under uri, the way Fulcio would, for an hour.
func issueLeaf(t *testing.T, key *ecdsa.PrivateKey, uri string) *cryptoutil.X509Signer {
	t.Helper()
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	u, err := url.Parse(uri)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{u}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, ca)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	s, err := cryptoutil.NewX509Signer(cryptoutil.NewECDSASigner(key, crypto.SHA256), cert, nil, nil)
	require.NoError(t, err)
	return s
}

type tsaFunc func() ([]byte, error)

func (f tsaFunc) Timestamp(context.Context, io.Reader) ([]byte, error) { return f() }

type pipelineFixture struct {
	p         *Pipeline
	launch    Launch
	exchanges int
	uploaded  []byte
	bearer    string
}

func newPipeline(t *testing.T) *pipelineFixture {
	t.Helper()
	session, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	f := &pipelineFixture{launch: Launch{ID: "launch-1", ReceiptGitoid: testReceipt, Principal: principal, SessionKey: session}}
	f.p = &Pipeline{
		Exchange: func(context.Context, string) (Identity, error) {
			f.exchanges++
			return Identity{Token: "tok", SPIFFEID: principal, UploadToken: "bearer"}, nil
		},
		Leaf: func(_ context.Context, _ string, key *ecdsa.PrivateKey) (*cryptoutil.X509Signer, error) {
			return issueLeaf(t, key, principal), nil
		},
		TSA: tsaFunc(func() ([]byte, error) { return []byte("rfc3161-token"), nil }),
		Upload: func(_ context.Context, bearer string, env dsse.Envelope) (string, error) {
			f.bearer = bearer
			f.uploaded, _ = json.Marshal(env)
			return blobGitoid(f.uploaded), nil
		},
	}
	return f
}

func (f *pipelineFixture) sign() ([]byte, string, *nodeevidence.Refusal) {
	return f.p.Sign(context.Background(), f.launch, intoto.PayloadType, statement(nil))
}

func TestPipelineReturnsExactlyTheStoredEnvelope(t *testing.T) {
	f := newPipeline(t)
	env, gitoid, r := f.sign()
	require.Nil(t, r)
	assert.Equal(t, f.uploaded, env, "the bytes returned are the bytes stored")
	assert.Equal(t, blobGitoid(env), gitoid)
	assert.Equal(t, "bearer", f.bearer, "uploaded under the principal's own bearer")

	var e dsse.Envelope
	require.NoError(t, json.Unmarshal(env, &e))
	require.Len(t, e.Signatures, 1)
	assert.NotEmpty(t, e.Signatures[0].Timestamps)
	assert.Equal(t, statement(nil), e.Payload)

	_, _, r = f.sign()
	require.Nil(t, r)
	assert.Equal(t, 1, f.exchanges, "a leaf with time left is reused")
}

func TestPipelineRefusesWhatItCannotStand(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cases := []struct {
		name string
		edit func(t *testing.T, f *pipelineFixture)
		code string
	}{
		{"exchange refused", func(_ *testing.T, f *pipelineFixture) {
			f.p.Exchange = func(context.Context, string) (Identity, error) {
				return Identity{}, errors.New(`refused: {"error":"agent_credential_rejected","secret":"s3cret"}`)
			}
		}, nodeevidence.RefuseSignerIdentity},
		{"exchange answers another principal", func(_ *testing.T, f *pipelineFixture) {
			f.p.Exchange = func(context.Context, string) (Identity, error) {
				return Identity{Token: "t", SPIFFEID: "spiffe://td/tenant/t/agent/other", UploadToken: "b"}, nil
			}
		}, nodeevidence.RefuseSignerIdentity},
		{"exchange gives no upload bearer", func(_ *testing.T, f *pipelineFixture) {
			f.p.Exchange = func(context.Context, string) (Identity, error) {
				return Identity{Token: "t", SPIFFEID: principal}, nil
			}
		}, nodeevidence.RefuseSignerIdentity},
		{"leaf SAN is not the principal", func(t *testing.T, f *pipelineFixture) {
			f.p.Leaf = func(_ context.Context, _ string, key *ecdsa.PrivateKey) (*cryptoutil.X509Signer, error) {
				return issueLeaf(t, key, "spiffe://td/tenant/t/agent/other"), nil
			}
		}, nodeevidence.RefuseSignerIdentity},
		{"leaf for another key", func(t *testing.T, f *pipelineFixture) {
			f.p.Leaf = func(context.Context, string, *ecdsa.PrivateKey) (*cryptoutil.X509Signer, error) {
				return issueLeaf(t, other, principal), nil
			}
		}, nodeevidence.RefuseSignerIdentity},
		{"Fulcio down", func(_ *testing.T, f *pipelineFixture) {
			f.p.Leaf = func(context.Context, string, *ecdsa.PrivateKey) (*cryptoutil.X509Signer, error) {
				return nil, errors.New("unavailable")
			}
		}, nodeevidence.RefuseSignerIdentity},
		{"TSA error", func(_ *testing.T, f *pipelineFixture) {
			f.p.TSA = tsaFunc(func() ([]byte, error) { return nil, errors.New("tsa down") })
		}, nodeevidence.RefuseSignerTimestamp},
		{"TSA answers nothing", func(_ *testing.T, f *pipelineFixture) {
			f.p.TSA = tsaFunc(func() ([]byte, error) { return nil, nil })
		}, nodeevidence.RefuseSignerTimestamp},
		{"no TSA", func(_ *testing.T, f *pipelineFixture) { f.p.TSA = nil }, nodeevidence.RefuseSignerTimestamp},
		{"upload names other bytes", func(_ *testing.T, f *pipelineFixture) {
			f.p.Upload = func(context.Context, string, dsse.Envelope) (string, error) { return strings.Repeat("0", 64), nil }
		}, nodeevidence.RefuseSignerUpload},
		{"upload fails", func(_ *testing.T, f *pipelineFixture) {
			f.p.Upload = func(context.Context, string, dsse.Envelope) (string, error) { return "", errors.New("503") }
		}, nodeevidence.RefuseSignerUpload},
		{"launch without a session key", func(_ *testing.T, f *pipelineFixture) { f.launch.SessionKey = nil }, nodeevidence.RefuseSignerIdentity},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPipeline(t)
			tc.edit(t, f)
			env, gitoid, r := f.sign()
			require.NotNil(t, r)
			assert.Equal(t, tc.code, r.Code)
			assert.Nil(t, env, "no envelope leaves on a refusal")
			assert.Empty(t, gitoid)
			assert.NotContains(t, r.Message, "s3cret", "the exchange's answer never reaches the agent")
		})
	}
}

// The Archivista adapter sends the principal's bearer, and the gitoid of the
// bytes the server received is the gitoid of the bytes the pipeline returns.
func TestArchivistaUploadStoresTheBytesThePipelineReturns(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		_ = json.NewEncoder(w).Encode(map[string]string{"gitoid": blobGitoid(body)})
	}))
	defer srv.Close()
	f := newPipeline(t)
	f.p.Upload = ArchivistaUpload(srv.URL)
	env, gitoid, r := f.sign()
	require.Nil(t, r)
	assert.Equal(t, "Bearer bearer", gotAuth)
	assert.Equal(t, blobGitoid(env), gitoid)
}

// A cached leaf near its end is not used: the next signature exchanges again.
func TestPipelineRenewsALeafAboutToExpire(t *testing.T) {
	f := newPipeline(t)
	_, _, r := f.sign()
	require.Nil(t, r)
	f.p.Now = func() time.Time { return time.Now().Add(time.Hour - time.Minute) }
	_, _, r = f.sign()
	require.Nil(t, r)
	assert.Equal(t, 2, f.exchanges)
}
