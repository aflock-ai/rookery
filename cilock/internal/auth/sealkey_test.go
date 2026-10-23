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

// jade:ring local

package auth

import (
	"testing"
)

// A credential sealed to the key and its state opens; one sealed to another
// ceremony's state or key does not, with the one uniform error.
func TestSealKeyOpensOnlyItsOwnCeremony(t *testing.T) {
	k, err := NewSealKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(k.State()) < 16 || len(k.State()) > 128 {
		t.Fatalf("state is %d chars; the contract wants 16..128", len(k.State()))
	}
	eph, sealed := sealForTest(t, k.PublicKeyB64(), "refresh-credential", k.State())
	got, err := k.Open(eph, sealed)
	if err != nil || got != "refresh-credential" {
		t.Fatalf("Open = %q, %v; want the sealed credential", got, err)
	}

	eph, sealed = sealForTest(t, k.PublicKeyB64(), "refresh-credential", "another ceremony's state")
	if _, err := k.Open(eph, sealed); err != errSealOpen {
		t.Fatalf("a seal bound to another state opened: %v", err)
	}
	other, err := NewSealKey()
	if err != nil {
		t.Fatal(err)
	}
	eph, sealed = sealForTest(t, other.PublicKeyB64(), "refresh-credential", k.State())
	if _, err := k.Open(eph, sealed); err != errSealOpen {
		t.Fatalf("a seal to another key opened: %v", err)
	}
	if k.State() == other.State() || k.PublicKeyB64() == other.PublicKeyB64() {
		t.Fatal("two ceremonies share a key or a state")
	}
}
