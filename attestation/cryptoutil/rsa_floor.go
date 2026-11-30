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
	"crypto/rsa"
	"fmt"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/log"
)

// MinRSABits is the RSA modulus floor (#24608). It is observed, not enforced:
// a verification below it is counted and warned, then verified as before. The
// refusal ships after one release of observation (crypto-agility D-3).
const MinRSABits = 2048

// RSA signature schemes, as ObserveRSAVerify and RSAVerifications name them.
const (
	SchemeRSAPSS      = "RSASSA-PSS"
	SchemeRSAPKCS1v15 = "RSASSA-PKCS1-v1_5"
)

// RSAVerifyKind is one RSA verification shape: modulus size and scheme.
type RSAVerifyKind struct {
	Bits   int
	Scheme string
}

var (
	rsaVerificationsMu sync.Mutex
	rsaVerifications   = map[RSAVerifyKind]int64{}
)

// rsaFloorWarnInterval bounds the below-floor warning to one line per kind per
// interval; the line carries the suppressed count, so the rate stays readable.
const rsaFloorWarnInterval = time.Minute

// ObserveRSAVerify counts one RSA signature that verified, by modulus size and
// scheme, and warns when the modulus is below MinRSABits. It never refuses.
// Call it only after the signature verified: a failed attempt against a key
// says nothing about what signers use.
func ObserveRSAVerify(pub *rsa.PublicKey, scheme string) {
	k := RSAVerifyKind{Bits: pub.N.BitLen(), Scheme: scheme}
	rsaVerificationsMu.Lock()
	rsaVerifications[k]++
	rsaVerificationsMu.Unlock()
	if k.Bits < MinRSABits {
		log.WarnEvery(rsaFloorWarnInterval, fmt.Sprintf(
			"rsa verification below floor (observe only, #24608): modulus_bits=%d floor_bits=%d scheme=%s",
			k.Bits, MinRSABits, k.Scheme))
	}
}

// RSAVerifications returns how many RSA signatures this process has verified,
// by modulus size and scheme.
func RSAVerifications() map[RSAVerifyKind]int64 {
	rsaVerificationsMu.Lock()
	defer rsaVerificationsMu.Unlock()
	out := make(map[RSAVerifyKind]int64, len(rsaVerifications))
	for k, n := range rsaVerifications {
		out[k] = n
	}
	return out
}
