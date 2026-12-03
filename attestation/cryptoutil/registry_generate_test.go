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
	"crypto/rand"
	"testing"
)

// Every registry entry either makes a key its own MatchKey accepts, or refuses:
// a verify-only id, a non-ECDSA family and the zero Algorithm never yield a key
// of some other kind.
func TestAlgorithmGenerateKey(t *testing.T) {
	for _, a := range append(Algorithms(), Algorithm{}) {
		key, err := a.GenerateKey(rand.Reader)
		wantKey := a.Family == FamilyECDSA && !a.VerifyOnly
		if !wantKey {
			if err == nil || key != nil {
				t.Errorf("%q: GenerateKey = %T, %v; want a refusal", a.ID, key, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%q: %v", a.ID, err)
		}
		if !a.MatchKey(key.Public()) {
			t.Errorf("%q: the generated key does not match its own algorithm", a.ID)
		}
	}
}
