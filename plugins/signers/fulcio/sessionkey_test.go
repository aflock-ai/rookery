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
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	fulciopb "github.com/sigstore/fulcio/pkg/generated/protobuf"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

func writeKeyFile(t *testing.T, block *pem.Block, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "session.key")
	require.NoError(t, os.WriteFile(p, pem.EncodeToMemory(block), 0o600))
	require.NoError(t, os.Chmod(p, mode))
	return p
}

func p256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

func sec1Block(t *testing.T, k *ecdsa.PrivateKey) *pem.Block {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(k)
	require.NoError(t, err)
	return &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}
}

func TestLoadSessionKeyAcceptsP256InBothEncodings(t *testing.T) {
	k := p256Key(t)
	got, err := LoadSessionKey(writeKeyFile(t, sec1Block(t, k), 0o600))
	require.NoError(t, err)
	require.True(t, got.Equal(k))

	der, err := x509.MarshalPKCS8PrivateKey(k)
	require.NoError(t, err)
	got, err = LoadSessionKey(writeKeyFile(t, &pem.Block{Type: "PRIVATE KEY", Bytes: der}, 0o400))
	require.NoError(t, err)
	require.True(t, got.Equal(k))
}

// The session key is the secret that binds a collection to its launch receipt
// (ALPS 2 check B7). A key file anyone else can read is a key anyone else can
// sign with, so every group and other permission bit is refused, read or not.
func TestLoadSessionKeyRefusesPermissiveModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits")
	}
	k := p256Key(t)
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o610, 0o601, 0o620, 0o602, 0o666} {
		_, err := LoadSessionKey(writeKeyFile(t, sec1Block(t, k), mode))
		require.Error(t, err, "mode %o", mode)
		require.Contains(t, err.Error(), "readable or writable by others", "mode %o", mode)
	}
}

func TestLoadSessionKeyRefusesWrongShapes(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p384DER, err := x509.MarshalECPrivateKey(p384)
	require.NoError(t, err)
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edDER, err := x509.MarshalPKCS8PrivateKey(edPriv)
	require.NoError(t, err)
	enc := func(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }

	for name, body := range map[string][]byte{
		"p384":        enc("EC PRIVATE KEY", p384DER),
		"ed25519":     enc("PRIVATE KEY", edDER),
		"public only": enc("PUBLIC KEY", []byte{1}),
		"garbage der": enc("EC PRIVATE KEY", []byte("no")),
		"not pem":     []byte("hello"),
		"two keys":    append(pem.EncodeToMemory(sec1Block(t, p256Key(t))), pem.EncodeToMemory(sec1Block(t, p256Key(t)))...),
	} {
		p := filepath.Join(t.TempDir(), "k")
		require.NoError(t, os.WriteFile(p, body, 0o600))
		_, err := LoadSessionKey(p)
		require.Error(t, err, name)
	}
	_, err = LoadSessionKey(t.TempDir())
	require.Error(t, err, "a directory is not a key file")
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
// not leave cilock signing under it. (The success path, a leaf for the session
// key, is driven end to end in cilock/cli/keyloader_sessionkey_test.go.)
func TestSignerRefusesLeafForAnotherKey(t *testing.T) {
	url, calls := cannedFulcio(t)
	_, err := New(WithFulcioURL(url), WithToken(generateTestToken("a@b.c", "")), WithUseHTTP(true), WithSessionKey(p256Key(t))).Signer(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not certify the session key")
	require.Equal(t, 1, *calls)
}
