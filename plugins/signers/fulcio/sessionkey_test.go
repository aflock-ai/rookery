// jade:ring local
// Copyright 2026 The Aflock Authors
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

package fulcio

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"

	fulciopb "github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

func p256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

// cannedFulcio answers every request with the fixed chain generateCertChain
// builds, whose leaf certifies a key cilock never held: a CA that answers for
// the wrong key.
func cannedFulcio(t *testing.T) (string, *int) {
	t.Helper()
	resp, err := protojson.Marshal(&fulciopb.SigningCertificate{
		Certificate: &fulciopb.SigningCertificate_SignedCertificateEmbeddedSct{
			SignedCertificateEmbeddedSct: &fulciopb.SigningCertificateEmbeddedSCT{
				Chain: &fulciopb.CertificateChain{Certificates: generateCertChain(t)},
			},
		},
	})
	require.NoError(t, err)
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(resp)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &calls
}

// B7 needs the leaf to certify the session key. A leaf for any other key must
// not leave the node signing under it. (The success path, a leaf for the
// session key, is driven in cilock/cli/stale_session_key_test.go.)
func TestSignerRefusesLeafForAnotherKey(t *testing.T) {
	url, calls := cannedFulcio(t)
	_, err := New(WithFulcioURL(url), WithToken(generateTestToken("a@b.c", "")), WithUseHTTP(true), WithSessionKey(p256Key(t))).Signer(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not certify the session key")
	require.Equal(t, 1, *calls)
}
