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

//go:build !go1.27

package cryptoutil

import "crypto"

// Before Go 1.27 there is no crypto/mldsa: the registry lists no ML-DSA id and
// crypto/x509 parses no ML-DSA key, so nothing reaches these (mldsa.go).

func mldsaAvailable() bool { return false }

func matchMLDSAKey(Algorithm, crypto.PublicKey) bool { return false }

func newMLDSASignerFor(interface{}) (Signer, bool, error) { return nil, false, nil }

func newMLDSAVerifierFor(interface{}) (Verifier, bool, error) { return nil, false, nil }

func mldsaUnavailableFor([]byte) error { return nil }

func mldsaVerifies(crypto.PublicKey, []byte, []byte) bool { return false }

// verifiedMLDSAAlgorithm: no ML-DSA verifier exists in this build.
func verifiedMLDSAAlgorithm(Verifier) (string, bool) { return "", false }
