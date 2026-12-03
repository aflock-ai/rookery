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

package cryptoutil

import (
	"crypto/ecdsa"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

// Every ECDSA entry names a curve a key can be made on, and that key fits the
// entry; no other family has a curve.
func TestAlgorithmCurve(t *testing.T) {
	for _, a := range Algorithms() {
		if a.Family != FamilyECDSA {
			require.Nil(t, a.Curve(), a.ID)
			continue
		}
		require.NotNil(t, a.Curve(), a.ID)
		k, err := ecdsa.GenerateKey(a.Curve(), rand.Reader)
		require.NoError(t, err, a.ID)
		require.True(t, a.MatchKey(&k.PublicKey), a.ID)
	}
}
