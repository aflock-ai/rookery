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

package nodeevidence

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// TestAppleChallengesArePinned pins the bytes the helper, cilockd and the
// platform must agree on to vectors computed independently (Python hashlib),
// so a refactor on one side cannot silently refuse every Mac node.
func TestAppleChallengesArePinned(t *testing.T) {
	var tenant, attempt [16]byte
	for i := range 16 {
		tenant[i], attempt[i] = byte(i), byte(16+i)
	}
	nonce, spki := bytes.Repeat([]byte{0xaa}, 32), [32]byte(bytes.Repeat([]byte{0xbb}, 32))
	for name, c := range map[string]struct{ got, want string }{
		"attest":   {hex.EncodeToString(AppleAttestChallenge(tenant, spki)), "3bcf0e0dc0f9bd4d528c61ad0aa94913699804e46acf4e8cf643f6b392968089"},
		"activate": {hex.EncodeToString(AppleActivateChallenge(attempt, nonce, spki)), "dab8f07d3e19f76c468f095614dfc922dce206ca5d68ec7318b0958998a8c173"},
	} {
		if c.got != c.want {
			t.Errorf("%s challenge = %s, want %s", name, c.got, c.want)
		}
	}
	proof := AppleProofMessage(attempt, nonce)
	want := append(append([]byte("cilock-node-apple-activate-v1\x00"), attempt[:]...), nonce...)
	if !bytes.Equal(proof, want) {
		t.Errorf("proof message = %x, want %x", proof, want)
	}
}
