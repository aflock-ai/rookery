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

package policy

import (
	"errors"
	"testing"

	"github.com/aflock-ai/rookery/attestation/demokey"
)

// Enforced hardening refuses a policy that trusts the demo key; with the check
// off (the try sandbox's verifier) the same policy yields a verifier.
func TestRejectDemoKey(t *testing.T) {
	saved := Hardening()
	t.Cleanup(func() { SetHardening(saved) })
	p := Policy{PublicKeys: map[string]PublicKey{demokey.KeyID(): {KeyID: demokey.KeyID(), Key: []byte(demokey.PublicPEM)}}}

	SetHardening(EnforcedHardening())
	_, err := p.PublicKeyVerifiers(nil)
	var trusted ErrDemoKeyTrusted
	if !errors.As(err, &trusted) {
		t.Fatalf("enforced hardening: want ErrDemoKeyTrusted, got %v", err)
	}

	h := EnforcedHardening()
	h.RejectDemoKey = false
	SetHardening(h)
	v, err := p.PublicKeyVerifiers(nil)
	if err != nil || v[demokey.KeyID()] == nil {
		t.Fatalf("sandbox hardening: want a verifier, got %v, %v", v, err)
	}
}
