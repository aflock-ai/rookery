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
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aflock-ai/rookery/attestation/log"
)

// DefaultMinRSABits is the RSA modulus floor (#24608) until SetMinRSABits
// moves it. A signature from a smaller key is refused even when it verifies.
// The floor was observed for one release first (crypto-agility D-3).
const DefaultMinRSABits = 2048

// LowestMinRSABits is the lowest floor SetMinRSABits takes: crypto/rsa's own.
// Setting the floor back to it is the undo for the refusal.
const LowestMinRSABits = 1024

// ErrRSABelowFloor is the refusal of a signature whose RSA modulus is smaller
// than MinRSABits.
var ErrRSABelowFloor = errors.New("rsa modulus below floor")

// minRSABits holds the floor SetMinRSABits set; 0 is DefaultMinRSABits.
var minRSABits atomic.Int64

// MinRSABits is the RSA modulus floor this process enforces.
func MinRSABits() int {
	if n := minRSABits.Load(); n != 0 {
		return int(n)
	}
	return DefaultMinRSABits
}

// SetMinRSABits sets the process's RSA modulus floor, for a binary that reads
// it from configuration at start. A floor below LowestMinRSABits is an error
// and changes nothing: no configuration turns the floor off.
func SetMinRSABits(bits int) error {
	if bits < LowestMinRSABits {
		return fmt.Errorf("rsa modulus floor %d bits is below the lowest allowed, %d", bits, LowestMinRSABits)
	}
	minRSABits.Store(int64(bits))
	return nil
}

// RSA signature schemes, as AdmitRSAVerify and RSAVerifications name them.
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
// size and scheme, and refuses nothing. It is for a site whose key size a
// third party fixed below the floor (the AWS instance identity document's
// RSA-1024 keys), which says so where it calls this; every other site calls
// AdmitRSAVerify.
func ObserveRSAVerify(site RSASite, pub *rsa.PublicKey, scheme string) RSASiteVerifyKind {
	k := RSASiteVerifyKind{Site: site.name, RSAVerifyKind: RSAVerifyKind{Bits: pub.N.BitLen(), Scheme: scheme}}
	rsaVerificationsMu.Lock()
	rsaVerifications[k]++
	rsaVerificationsMu.Unlock()
	return k
}

// AdmitRSAVerify decides an RSA signature that verified at site: it counts the
// signature by modulus size and scheme, then refuses it with ErrRSABelowFloor
// when the modulus is below MinRSABits. Call it only after the signature
// verified (a failed attempt says nothing about what signers use), and return
// its error as the verification's: a refused signature did not verify.
func AdmitRSAVerify(site RSASite, pub *rsa.PublicKey, scheme string) error {
	k := ObserveRSAVerify(site, pub, scheme)
	floor := MinRSABits()
	if k.Bits >= floor {
		return nil
	}
	log.WarnEvery(rsaFloorWarnInterval, fmt.Sprintf(
		"rsa verification below floor refused (#24608): site=%s modulus_bits=%d floor_bits=%d scheme=%s",
		k.Site, k.Bits, floor, k.Scheme))
	return fmt.Errorf("%w: %s: %d-bit key, %s, floor is %d bits", ErrRSABelowFloor, k.Site, k.Bits, k.Scheme, floor)
}

// AdmitRSAChains decides the RSA certificate signatures crypto/x509 checked to
// build chains, which a Certificate.Verify returns. Each link child->issuer
// whose issuer key is RSA is admitted once (AdmitRSAVerify), by the issuer's
// modulus and the child's signature scheme, however many returned chains share
// it. The root's own self-signature is never checked by crypto/x509, so it is
// neither counted nor refused. Every link is counted. The chains are admitted
// when at least one has no refused link (any one of them is a valid path to a
// trusted root); otherwise the first refusal is returned. Pass only chains a
// successful Verify returned, and at least one: no chain admits nothing.
func AdmitRSAChains(site RSASite, chains [][]*x509.Certificate) error {
	// Keyed by content: the roots and intermediates pools may hold separate
	// parses of one certificate, and the link is still one signature.
	verdicts := map[[2]string]error{}
	var refusals []error
	for _, chain := range chains {
		// Every chain is decided, even after one admitted, so every link counts.
		if err := admitRSAChain(site, chain, verdicts); err != nil {
			refusals = append(refusals, err)
		}
	}
	switch {
	case len(chains) == 0:
		return errors.New("rsa floor: no certificate chain to admit")
	case len(refusals) < len(chains):
		return nil
	default:
		return refusals[0]
	}
}

// admitRSAChain decides each link of one chain, once per link across the
// chains verdicts has seen, and returns the chain's first refusal.
func admitRSAChain(site RSASite, chain []*x509.Certificate, verdicts map[[2]string]error) error {
	var refused error
	for i := 0; i+1 < len(chain); i++ {
		link := [2]string{string(chain[i].Raw), string(chain[i+1].Raw)}
		err, seen := verdicts[link]
		if !seen {
			err = admitRSALink(site, chain[i], chain[i+1])
			verdicts[link] = err
		}
		if refused == nil {
			refused = err
		}
	}
	return refused
}

// admitRSALink decides the signature issuer made over child, when issuer's
// key is RSA; any other key type is not this floor's to decide.
func admitRSALink(site RSASite, child, issuer *x509.Certificate) error {
	pub, ok := issuer.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil
	}
	if err := AdmitRSAVerify(site, pub, certSignatureScheme(child.SignatureAlgorithm)); err != nil {
		return fmt.Errorf("certificate %q issued by %q: %w", child.Subject.String(), issuer.Subject.String(), err)
	}
	return nil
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
