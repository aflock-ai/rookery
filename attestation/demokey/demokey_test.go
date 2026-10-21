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

package demokey

import (
	"bytes"
	"crypto"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// The two halves belong together: a signature by PrivatePEM verifies under PublicPEM.
func TestDemoKeyPairs(t *testing.T) {
	s, err := cryptoutil.NewSignerFromReader(bytes.NewReader([]byte(PrivatePEM)))
	if err != nil {
		t.Fatalf("private key: %v", err)
	}
	v, err := cryptoutil.NewVerifierFromReader(bytes.NewReader([]byte(PublicPEM)))
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	msg := []byte("pushgate demo")
	sig, err := s.Sign(bytes.NewReader(msg))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := v.Verify(bytes.NewReader(msg), sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
	sid, _ := s.KeyID()
	if sid != KeyID() || len(KeyID()) != 64 {
		t.Fatalf("key id %q != signer key id %q", KeyID(), sid)
	}
	_ = crypto.SHA256
}
