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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
)

// IdentifyAlgorithm names the registry algorithm under which sig is a valid
// signature of message by pub (docs/design/planned/crypto-algorithm-registry.md,
// "archivista_signatures.algorithm"). It tries every entry whose MatchKey
// holds, in registry order, and returns the first id that verifies, or
// AlgorithmUnregistered when none does.
//
// It is a label, never an admission: it tries both RSA paddings and every
// hash, which a verifier must not do (rsa.go), and it applies no modulus
// floor. It records nothing in AlgorithmVerifications, which counts
// verifications a caller relied on.
func IdentifyAlgorithm(pub crypto.PublicKey, message, sig []byte) string {
	for _, a := range algorithms {
		if a.MatchKey(pub) && a.verifies(pub, message, sig) {
			return a.ID
		}
	}
	return AlgorithmUnregistered
}

// verifies reports whether sig is valid for message under a. The caller has
// checked a.MatchKey(pub).
func (a Algorithm) verifies(pub crypto.PublicKey, message, sig []byte) bool {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		d, ok := digestFor(a.hash, message)
		return ok && ecdsa.VerifyASN1(k, d, sig)
	case ed25519.PublicKey:
		return ed25519.Verify(k, message, sig)
	case *rsa.PublicKey:
		d, ok := digestFor(a.hash, message)
		if !ok {
			return false
		}
		if a.rsaScheme == SchemeRSAPKCS1v15 {
			return rsa.VerifyPKCS1v15(k, a.hash, d, sig) == nil
		}
		return rsa.VerifyPSS(k, a.hash, d, sig, pssOptions(a.hash)) == nil
	}
	return mldsaVerifies(pub, message, sig)
}

func digestFor(h crypto.Hash, message []byte) ([]byte, bool) {
	if h == 0 || !h.Available() {
		return nil, false
	}
	hh := h.New()
	hh.Write(message)
	return hh.Sum(nil), true
}
