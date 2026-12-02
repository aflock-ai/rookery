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
	"crypto/x509"
	"fmt"
	"slices"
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

// RSASiteVerifyKind is one RSA verification shape at one site.
type RSASiteVerifyKind struct {
	Site string
	RSAVerifyKind
}

// RSASite names one place in code that verifies RSA signatures, so the counts
// say who a refusal below the floor would break. Declare each site once, in a
// package-level var, with NewRSASite: the set of sites is then fixed by what
// the binary links, never by input, and every site is listed (RSASites) from
// process start, before it verifies anything.
type RSASite struct{ name string }

// Name is the site's name, as RSASites and RSAVerificationsBySite report it.
func (s RSASite) Name() string { return s.name }

var (
	rsaVerificationsMu sync.Mutex
	rsaVerifications   = map[RSASiteVerifyKind]int64{}
	rsaSites           = map[string]bool{}
)

// NewRSASite declares a verification site. Declaring a name twice names the
// same site. An empty name panics: it is a programming error, made at init.
func NewRSASite(name string) RSASite {
	if name == "" {
		panic("cryptoutil.NewRSASite: empty site name")
	}
	rsaVerificationsMu.Lock()
	rsaSites[name] = true
	rsaVerificationsMu.Unlock()
	return RSASite{name: name}
}

// RSASites returns every declared site's name, sorted.
func RSASites() []string {
	rsaVerificationsMu.Lock()
	out := make([]string, 0, len(rsaSites))
	for name := range rsaSites {
		out = append(out, name)
	}
	rsaVerificationsMu.Unlock()
	slices.Sort(out)
	return out
}

// rsaFloorWarnInterval bounds the below-floor warning to one line per kind per
// interval; the line carries the suppressed count, so the rate stays readable.
const rsaFloorWarnInterval = time.Minute

// ObserveRSAVerify counts one RSA signature that verified at site, by modulus
// size and scheme, and warns when the modulus is below MinRSABits. It never refuses.
// Call it only after the signature verified: a failed attempt against a key
// says nothing about what signers use.
func ObserveRSAVerify(site RSASite, pub *rsa.PublicKey, scheme string) {
	k := RSASiteVerifyKind{Site: site.name, RSAVerifyKind: RSAVerifyKind{Bits: pub.N.BitLen(), Scheme: scheme}}
	rsaVerificationsMu.Lock()
	rsaVerifications[k]++
	rsaVerificationsMu.Unlock()
	if k.Bits < MinRSABits {
		log.WarnEvery(rsaFloorWarnInterval, fmt.Sprintf(
			"rsa verification below floor (observe only, #24608): site=%s modulus_bits=%d floor_bits=%d scheme=%s",
			k.Site, k.Bits, MinRSABits, k.Scheme))
	}
}

// ObserveRSAChains counts the RSA certificate signatures crypto/x509 checked to
// build chains, which a Certificate.Verify returns. Each link child->issuer
// whose issuer key is RSA counts once, by the issuer's modulus and the child's
// signature scheme, however many returned chains share it. The root's own
// self-signature is never checked by crypto/x509, so it is not counted. Pass
// only chains a successful Verify returned.
func ObserveRSAChains(site RSASite, chains [][]*x509.Certificate) {
	// Keyed by content: the roots and intermediates pools may hold separate
	// parses of one certificate, and the link is still one signature.
	seen := map[[2]string]bool{}
	for _, chain := range chains {
		for i := 0; i+1 < len(chain); i++ {
			link := [2]string{string(chain[i].Raw), string(chain[i+1].Raw)}
			if seen[link] {
				continue
			}
			seen[link] = true
			if pub, ok := chain[i+1].PublicKey.(*rsa.PublicKey); ok {
				ObserveRSAVerify(site, pub, certSignatureScheme(chain[i].SignatureAlgorithm))
			}
		}
	}
}

func certSignatureScheme(alg x509.SignatureAlgorithm) string {
	switch alg {
	case x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		return SchemeRSAPSS
	default:
		return SchemeRSAPKCS1v15
	}
}

// RSAVerifications returns how many RSA signatures this process has verified,
// by modulus size and scheme, summed over every site.
func RSAVerifications() map[RSAVerifyKind]int64 {
	rsaVerificationsMu.Lock()
	defer rsaVerificationsMu.Unlock()
	out := map[RSAVerifyKind]int64{}
	for k, n := range rsaVerifications {
		out[k.RSAVerifyKind] += n
	}
	return out
}

// RSAVerificationsBySite returns how many RSA signatures this process has
// verified, by site, modulus size and scheme.
func RSAVerificationsBySite() map[RSASiteVerifyKind]int64 {
	rsaVerificationsMu.Lock()
	defer rsaVerificationsMu.Unlock()
	out := make(map[RSASiteVerifyKind]int64, len(rsaVerifications))
	for k, n := range rsaVerifications {
		out[k] = n
	}
	return out
}

// RSA floor sites in this package (#24608): RSAVerifier, the X509Verifier
// chain, and CT log SCTs.
var (
	rsaVerifierSite  = NewRSASite("rsa-verifier")
	x509VerifierSite = NewRSASite("x509-verifier")
	ctSCTSite        = NewRSASite("ct-sct")
)
