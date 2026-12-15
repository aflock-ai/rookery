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

import "strings"

// VerifiedAlgorithm names the registry id v checks signatures under, from its
// key, the hash it was built with and, for RSA, its scheme, and the RSA
// modulus size (0 for other keys). An X.509 verifier answers for its leaf key,
// under the scheme a declaring root chose for it (WithLeafAlgorithms).
// A shape the registry does not list, or a verifier this package did not
// build, is AlgorithmUnregistered: an algorithm policy refuses that, so a
// verifier type nobody taught it about cannot pass as a live algorithm.
func VerifiedAlgorithm(v Verifier) (id string, rsaBits int) {
	switch k := v.(type) {
	case *X509Verifier:
		// The scheme Verify checked the leaf under: a declaring root's
		// (leafAlgorithms) when one is reached, else the inferred one.
		leaf, err := k.leafVerifier()
		if err != nil {
			return AlgorithmUnregistered, 0
		}
		return VerifiedAlgorithm(leaf)
	case *DeclaredVerifier:
		_, bits := VerifiedAlgorithm(k.inner)
		return k.alg.ID, bits
	case *ECDSAVerifier:
		return registryID(inferAlgorithm(k.pub, k.hash, "")), 0
	case *ED25519Verifier:
		return registryID(inferAlgorithm(k.pub, 0, "")), 0
	case *RSAVerifier:
		if k.pub == nil || k.pub.N == nil {
			return AlgorithmUnregistered, 0
		}
		scheme := SchemeRSAPSS
		if k.pkcs1v15 {
			scheme = SchemeRSAPKCS1v15
		}
		return registryID(inferAlgorithm(k.pub, k.hash, scheme)), k.pub.N.BitLen()
	}
	if id, ok := verifiedMLDSAAlgorithm(v); ok {
		return registryID(id), 0
	}
	return AlgorithmUnregistered, 0
}

func registryID(inferred string) string {
	return strings.TrimPrefix(inferred, InferredAlgorithmPrefix)
}
