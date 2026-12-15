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

package cryptoutil

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// VerifiedAlgorithm names the scheme a declaring root chose, which an
// algorithm policy decides under (#25757): a P-384 leaf is inferred as
// ecdsa-p384-sha256, so reading the inferred id would decide a leaf the root
// pinned to ecdsa-p384-sha384 under a scheme it never verified with. A
// declaration the leaf cannot be decided under is unregistered, never the
// inferred id.
func TestVerifiedAlgorithmFollowsTheRootDeclaration(t *testing.T) {
	root, rootPriv, err := createRoot()
	require.NoError(t, err)
	leaves := declaredLeaves(t, root, rootPriv)
	for _, c := range []struct {
		leaf     string
		declared []string
		want     string
	}{
		{"p384-sha384", nil, "ecdsa-p384-sha256"},
		{"p384-sha384", []string{"ecdsa-p384-sha384"}, "ecdsa-p384-sha384"},
		{"p384-sha256", []string{"ecdsa-p384-sha256"}, "ecdsa-p384-sha256"},
		{"p256-sha256", []string{"ecdsa-p256-sha256", "ed25519"}, "ecdsa-p256-sha256"},
		{"p256-sha256", []string{"ecdsa-p384-sha384"}, AlgorithmUnregistered},
		{"p384-sha384", []string{"ecdsa-p384-sha256", "ecdsa-p384-sha384"}, AlgorithmUnregistered},
	} {
		var opts []X509VerifierOption
		if c.declared != nil {
			opts = append(opts, WithLeafAlgorithms(root, c.declared...))
		}
		v, err := NewX509Verifier(leaves[c.leaf].cert, nil, []*x509.Certificate{root}, time.Time{}, opts...)
		require.NoError(t, err)
		id, _ := VerifiedAlgorithm(v)
		require.Equal(t, c.want, id, "leaf %s declared %v", c.leaf, c.declared)
	}
}
