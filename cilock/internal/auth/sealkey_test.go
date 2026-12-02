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

// #24618: a key that offered seal_kem opens suite 0x02 and refuses a 0x01
// answer as a downgrade; one that never offered opens both, so an old
// platform's answer still opens.
func TestSealKeyOfferHybridBindsOpenToSuite2(t *testing.T) {
	plain, err := NewSealKey()
	if err != nil {
		t.Fatal(err)
	}
	eph, sealed := sealHybridForTest(t, plain.key.HybridPublicKeyB64(), plain.State(), "c2")
	if got, err := plain.Open(eph, sealed); err != nil || got != "c2" {
		t.Fatalf("a key that did not offer must still open 0x02: %q, %v", got, err)
	}

	k, err := NewSealKey()
	if err != nil {
		t.Fatal(err)
	}
	kem := k.OfferHybrid()
	if kem != k.key.HybridPublicKeyB64() {
		t.Fatal("OfferHybrid is not the key's seal_kem")
	}
	eph, sealed = sealHybridForTest(t, kem, k.State(), "c2")
	if got, err := k.Open(eph, sealed); err != nil || got != "c2" {
		t.Fatalf("Open 0x02 = %q, %v", got, err)
	}
	eph, sealed = sealForTest(t, k.PublicKeyB64(), "c1", k.State())
	if _, err := k.Open(eph, sealed); err != errSealOpen {
		t.Fatalf("a 0x01 answer after offering 0x02 opened: %v", err)
	}
}
