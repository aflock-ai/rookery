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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	fulciosigner "github.com/aflock-ai/rookery/plugins/signers/fulcio"
	"github.com/stretchr/testify/require"
)

// The session key now lives only in the node (alps2-node-signer.md section
// 7.1). CILOCK_SESSION_KEY_FILE is set only by a retired G1 shim, so `run`
// and `attest` refuse it, before the wrapped command runs, rather than ignore
// it and sign with a key no receipt names. An attacker who plants a key file
// and the variable gets a refusal, never a signature under that key.
func TestRunAndAttestRefuseAStaleSessionKeyFile(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(k)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "session.key")
	require.NoError(t, os.WriteFile(keyFile, der, 0o600))

	for name, value := range map[string]string{"a planted key file": keyFile, "set but empty": ""} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("CILOCK_SESSION_KEY_FILE", value)
			marker := filepath.Join(t.TempDir(), "ran")
			for _, args := range [][]string{
				{"run", "--offline", "--step", "s", "--outfile", filepath.Join(t.TempDir(), "o.json"), "--", "touch", marker},
				{"attest", "--offline", "--step", "s", "--outfile", filepath.Join(t.TempDir(), "a.json")},
			} {
				err := executeCmd(args...)
				require.Error(t, err, args[0])
				require.Contains(t, err.Error(), nodeevidence.RefuseSignerStaleSessionKey, args[0])
				require.NoFileExists(t, marker, "%s ran the wrapped command", args[0])
			}
		})
	}
}

// The node still requests its leaf with fulciosigner.WithSessionKey: the leaf
// must certify the session key the receipt commits to (B7).
func TestWithSessionKeyBindsTheFulcioLeaf(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	fulcio := newFakeFulcio(t, nil)
	token := unverifiedJWT(t, map[string]any{"email": "alice@acme.com", "exp": time.Now().Add(time.Hour).Unix()})
	s, err := fulciosigner.New(fulciosigner.WithFulcioURL(fulcio.URL), fulciosigner.WithToken(token),
		fulciosigner.WithUseHTTP(true), fulciosigner.WithSessionKey(key)).Signer(context.Background())
	require.NoError(t, err)
	_, err = s.Sign(bytes.NewBufferString("payload"))
	require.NoError(t, err)
	bundler, ok := s.(cryptoutil.TrustBundler)
	require.True(t, ok)
	want, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	require.Equal(t, want, bundler.Certificate().RawSubjectPublicKeyInfo)
}
