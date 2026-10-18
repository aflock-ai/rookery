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

package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/stretchr/testify/require"
)

// ALPS 2 check B7 (docs/design/planned/alps2-linux-v5.md §3.3): the collection's
// Fulcio leaf must certify the session key the in-box shim generated and the
// launch receipt commits to. CILOCK_SESSION_KEY_FILE names that key.

func writeSessionKey(t *testing.T, mode os.FileMode) (string, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(k)
	require.NoError(t, err)
	p := filepath.Join(t.TempDir(), "session.key")
	require.NoError(t, os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600))
	require.NoError(t, os.Chmod(p, mode))
	return p, k
}

func validToken(t *testing.T) string {
	return unverifiedJWT(t, map[string]any{"email": "alice@acme.com", "exp": time.Now().Add(time.Hour).Unix()})
}

func TestSessionKeyFileBindsTheFulcioLeaf(t *testing.T) {
	path, key := writeSessionKey(t, 0o600)
	fulcio := newFakeFulcio(t, nil)
	token := validToken(t)

	signers, err := loadSigners(context.Background(), staticFulcioSignerOptions(fulcio.URL, &token),
		options.KMSSignerProviderOptions{}, onlyFulcio, withSessionKeyFile(path))
	require.NoError(t, err)
	require.Len(t, signers, 1)
	_, err = signers[0].Sign(bytes.NewBufferString("payload"))
	require.NoError(t, err)

	bundler, ok := signers[0].(cryptoutil.TrustBundler)
	require.True(t, ok)
	want, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	require.Equal(t, want, bundler.Certificate().RawSubjectPublicKeyInfo,
		"the collection leaf must certify the session key the receipt commits to")
}

// A bad session key stops the run BEFORE the command, and never falls back to
// a fresh key (that would mint a collection no receipt can bind).
func TestSessionKeyFileIsCheckedBeforeTheCommand(t *testing.T) {
	fulcio := newFakeFulcio(t, nil)
	token := validToken(t)

	open, _ := writeSessionKey(t, 0o644)
	cases := map[string]string{
		"group and world readable": open,
		"missing":                  filepath.Join(t.TempDir(), "absent"),
	}
	for name, path := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadSigners(context.Background(), staticFulcioSignerOptions(fulcio.URL, &token),
				options.KMSSignerProviderOptions{}, onlyFulcio, withSessionKeyFile(path))
			require.Error(t, err)
			require.Contains(t, err.Error(), sessionKeyFileEnv)
		})
	}
	require.Empty(t, fulcio.Requests(), "no certificate may be requested for a refused session key")
}

// The binding lives in the Fulcio leaf; any other signer is refused.
func TestSessionKeyFileRequiresFulcioAsTheOnlySigner(t *testing.T) {
	path, _ := writeSessionKey(t, 0o600)
	token := validToken(t)
	fulcio := newFakeFulcio(t, nil)

	_, err := loadSigners(context.Background(), options.SignerOptions{}, options.KMSSignerProviderOptions{},
		map[string]struct{}{"file": {}}, withSessionKeyFile(path))
	require.Error(t, err)
	require.Contains(t, err.Error(), sessionKeyFileEnv)

	_, err = loadSigners(context.Background(), staticFulcioSignerOptions(fulcio.URL, &token), options.KMSSignerProviderOptions{},
		map[string]struct{}{"fulcio": {}, "file": {}}, withSessionKeyFile(path))
	require.Error(t, err)
	require.Contains(t, err.Error(), sessionKeyFileEnv)
}
