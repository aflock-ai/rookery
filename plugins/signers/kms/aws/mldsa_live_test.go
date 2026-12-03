// jade:ring local
// Copyright 2026 The Witness Contributors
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

//go:build go1.27

package aws

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"os"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/signer/kms"
	"github.com/stretchr/testify/require"
)

// TestKMSSignerMLDSALive signs with a real AWS KMS ML-DSA key and checks the
// signature is pure ML-DSA with the empty context, verified offline by
// crypto/mldsa and by KMS Verify. It runs only when ROOKERY_MLDSA_KMS_KEY
// names a key (key ARN or alias ARN; credentials from the usual AWS
// environment), so the ring never calls AWS. The fake-KMS tests pin the
// request shape; this one is the only check of KMS's own EXTERNAL_MU
// behaviour.
func TestKMSSignerMLDSALive(t *testing.T) {
	key := os.Getenv("ROOKERY_MLDSA_KMS_KEY")
	if key == "" {
		t.Skip("set ROOKERY_MLDSA_KMS_KEY to an AWS KMS ML_DSA_* key ARN to run")
	}
	for _, remote := range []bool{false, true} {
		ksp := kms.New(kms.WithRef("awskms:///"+key), kms.WithHash("SHA256"))
		co, ok := ksp.Options[providerName].(*awsClientOptions)
		require.True(t, ok)
		WithRemoteVerify(remote)(co)
		sv, err := LoadSignerVerifier(context.Background(), ksp)
		require.NoError(t, err)

		msg := bytes.Repeat([]byte("dsse pae "), 2000) // past the 4096-byte RAW limit
		sig, err := sv.Sign(bytes.NewReader(msg))
		require.NoError(t, err)
		require.NoError(t, sv.Verify(bytes.NewReader(msg), sig))
		require.Error(t, sv.Verify(bytes.NewReader(msg[1:]), sig))

		pemBytes, err := sv.Bytes()
		require.NoError(t, err)
		pub, err := cryptoutil.UnmarshalPEMToPublicKey(pemBytes)
		require.NoError(t, err)
		mpub, ok := pub.(*mldsa.PublicKey)
		require.True(t, ok, "KMS key is %T, not ML-DSA", pub)
		require.NoError(t, mldsa.Verify(mpub, msg, sig, nil), "pure ML-DSA, empty context")
		t.Logf("remote-verify=%v %s signature %d bytes verified", remote, mpub.Parameters(), len(sig))
	}
}
