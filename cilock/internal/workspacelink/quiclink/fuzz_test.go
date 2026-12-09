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

package quiclink

import "testing"

// FuzzPeerDigest feeds the one function that judges a peer's certificate
// arbitrary DER: it must not panic, and may accept only a single ML-DSA-65
// certificate.
func FuzzPeerDigest(f *testing.F) {
	id, err := NewIdentity()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(id.Cert.Certificate[0])
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x80})
	f.Fuzz(func(t *testing.T, der []byte) {
		d, err := peerDigest([][]byte{der})
		if err == nil && len(d) != 64 {
			t.Fatalf("accepted with digest %q", d)
		}
		if _, err := peerDigest([][]byte{der, der}); err == nil {
			t.Fatal("accepted a two certificate chain")
		}
	})
}
