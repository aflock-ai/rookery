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
	"fmt"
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

// A throttled exchange is its own refusal, naming how long to wait, so the
// client can tell "come back in 40s" from "this principal cannot sign".
func TestPipelineNamesAThrottle(t *testing.T) {
	f := newPipeline(t)
	f.p.Exchange = func(context.Context, string) (Identity, error) {
		return Identity{}, fmt.Errorf("exchange: %w", &ThrottledError{RetryAfter: 40*time.Second + 300*time.Millisecond})
	}
	env, _, r := f.sign()
	require.NotNil(t, r)
	assert.Nil(t, env)
	assert.Equal(t, nodeevidence.RefuseSignerThrottled, r.Code)
	assert.Equal(t, 41, r.RetryAfterSeconds, "rounded up, never early")
	assert.NoError(t, nodeevidence.SignResult{Type: nodeevidence.MsgSignResult, Refusal: r}.Check())
}

// A cached identity Fulcio refuses (its token revoked or expired under the
// node) is forgotten and exchanged afresh, once, inside the same signing.
func TestPipelineRefreshesACachedIdentityFulcioRefused(t *testing.T) {
	f := newPipeline(t)
	var forgot []string
	f.p.Invalidate = func(p string) { forgot = append(forgot, p) }
	f.p.Exchange = func(context.Context, string) (Identity, error) {
		f.exchanges++
		return Identity{Token: "tok", SPIFFEID: principal, UploadToken: "bearer", Cached: true}, nil
	}
	leaves := 0
	f.p.Leaf = func(_ context.Context, _ string, key *ecdsa.PrivateKey) (*cryptoutil.X509Signer, error) {
		leaves++
		if leaves == 1 {
			return nil, errors.New("401 Unauthorized")
		}
		return issueLeaf(t, key, principal), nil
	}
	_, _, r := f.sign()
	require.Nil(t, r)
	assert.Equal(t, []string{principal}, forgot)
	assert.Equal(t, 2, f.exchanges)
}

// A refusal is retried at most once, even when Exchange keeps answering
// from a cache Invalidate did not empty; a fresh identity is not retried.
func TestPipelineRetriesARefusedTokenAtMostOnce(t *testing.T) {
	for name, cached := range map[string]bool{"cached": true, "fresh": false} {
		t.Run(name, func(t *testing.T) {
			f := newPipeline(t)
			var forgot []string
			f.p.Invalidate = func(p string) { forgot = append(forgot, p) }
			f.p.Exchange = func(context.Context, string) (Identity, error) {
				f.exchanges++
				return Identity{Token: "tok", SPIFFEID: principal, UploadToken: "bearer", Cached: cached}, nil
			}
			f.p.Leaf = func(context.Context, string, *ecdsa.PrivateKey) (*cryptoutil.X509Signer, error) {
				return nil, errors.New("401 Unauthorized")
			}
			_, _, r := f.sign()
			require.NotNil(t, r)
			assert.Equal(t, nodeevidence.RefuseSignerIdentity, r.Code)
			want := 1
			if cached {
				want = 2
			}
			assert.Equal(t, want, f.exchanges)
			assert.Len(t, forgot, want, "a refused token is always forgotten")
		})
	}
}

// An upload refused under a cached bearer is retried once with a fresh one,
// the same envelope bytes, and the launch's leaf keeps the fresh bearer.
func TestPipelineRetriesAnUploadUnderAFreshBearer(t *testing.T) {
	f := newPipeline(t)
	var forgot []string
	f.p.Invalidate = func(p string) { forgot = append(forgot, p) }
	f.p.Exchange = func(context.Context, string) (Identity, error) {
		f.exchanges++
		return Identity{Token: "tok", SPIFFEID: principal, UploadToken: fmt.Sprintf("bearer-%d", f.exchanges), Cached: f.exchanges == 1}, nil
	}
	var bearers []string
	var bodies [][]byte
	f.p.Upload = func(_ context.Context, bearer string, env dsse.Envelope) (string, error) {
		bearers = append(bearers, bearer)
		b, _ := json.Marshal(env)
		bodies = append(bodies, b)
		if bearer == "bearer-1" {
			return "", errors.New("401 Unauthorized")
		}
		return blobGitoid(b), nil
	}
	env, _, r := f.sign()
	require.Nil(t, r)
	assert.Equal(t, []string{"bearer-1", "bearer-2"}, bearers)
	assert.Equal(t, bodies[0], bodies[1], "the same bytes, uploaded again")
	assert.Equal(t, bodies[1], env)
	assert.Equal(t, []string{principal}, forgot)

	_, _, r = f.sign()
	require.Nil(t, r)
	assert.Equal(t, "bearer-2", bearers[len(bearers)-1])
	assert.Equal(t, 2, f.exchanges)
}

// An upload that fails under a fresh bearer is not retried.
func TestPipelineDoesNotRetryAFreshBearer(t *testing.T) {
	f := newPipeline(t)
	f.p.Invalidate = func(string) { t.Fatal("nothing cached to forget") }
	uploads := 0
	f.p.Upload = func(context.Context, string, dsse.Envelope) (string, error) {
		uploads++
		return "", errors.New("503")
	}
	_, _, r := f.sign()
	require.NotNil(t, r)
	assert.Equal(t, nodeevidence.RefuseSignerUpload, r.Code)
	assert.Equal(t, 1, uploads)
}
