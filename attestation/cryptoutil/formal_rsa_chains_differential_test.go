// jade:ring local

package cryptoutil

// formal:differential signing-trust TestFormalRSAChainsDifferential
//
// Binds the Lean model of how the RSA modulus floor combines the links of the chains crypto/x509 returned
// (formal/signing-trust, SigningTrust/RsaChains.lean) to AdmitRSAChains. The "rsaChains" rows of the model's vectors give
// each case a list of chains of links: a child, its issuer, whether the issuer's key is RSA and its modulus size. A link
// has no signature of its own to check here (AdmitRSAChains decides signatures crypto/x509 already verified), so each
// certificate is a bare x509.Certificate with the identity as its Raw bytes and subject, the issuer's key as its public
// key and an RSA signature algorithm on the child. The model's verdict, and for a refusal which link it names, must be the
// code's. The per-signature floor is the crypto-agility model's; this holds only how links and chains combine.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type formalRSALink struct {
	Child, Issuer int
	RSA           bool
	Bits          int
}

type formalRSACase struct {
	Chains [][]formalRSALink
	Out    struct {
		Verdict       string
		Child, Issuer int
	}
}

// formalRSACert is the certificate with identity id: its Raw bytes and subject name the identity, and key is the public key it
// carries (an issuer's, when a chain's next link reads it).
func formalRSACert(id int, key any) *x509.Certificate {
	return &x509.Certificate{
		Raw:                []byte(fmt.Sprintf("cert-%d", id)),
		Subject:            pkix.Name{CommonName: fmt.Sprintf("c%d", id)},
		PublicKey:          key,
		SignatureAlgorithm: x509.SHA256WithRSA,
	}
}

func formalRSAKey(l formalRSALink) any {
	if !l.RSA {
		return &ecdsa.PublicKey{Curve: elliptic.P256()}
	}
	// A modulus of exactly l.Bits bits: only its size is read.
	return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(l.Bits-1)), E: 65537}
}

func TestFormalRSAChainsDifferential(t *testing.T) {
	path := filepath.Join("..", "..", "formal", "signing-trust", "vectors", "signing-trust.json")
	raw, err := os.ReadFile(path) //nolint:gosec // the committed model vectors
	if err != nil {
		if os.Getenv("JADE_FORMAL_DIFFERENTIAL") != "" {
			t.Fatalf("JADE_FORMAL_DIFFERENTIAL is set but the model's vectors are unreadable: %v", err)
		}
		t.Skipf("formal vectors not on disk (%v); the differential needs the repository checkout", err)
	}
	var v struct {
		RSAChains []formalRSACase `json:"rsaChains"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	if len(v.RSAChains) < 990 {
		t.Fatalf("%d rsaChains rows; the model generates 997", len(v.RSAChains))
	}
	// The model's floor is DefaultMinRSABits; pin it for the run and put back whatever the process had.
	prev := MinRSABits()
	if err := SetMinRSABits(DefaultMinRSABits); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetMinRSABits(prev) })

	seen := map[string]int{}
	for i, c := range v.RSAChains {
		chains := make([][]*x509.Certificate, 0, len(c.Chains))
		for _, links := range c.Chains {
			var chain []*x509.Certificate
			for k, l := range links {
				if k == 0 {
					chain = append(chain, formalRSACert(l.Child, nil))
				}
				chain = append(chain, formalRSACert(l.Issuer, formalRSAKey(l)))
			}
			if len(links) == 0 {
				chain = append(chain, formalRSACert(1, nil)) // a chain of one certificate has no link
			}
			chains = append(chains, chain)
		}
		err := AdmitRSAChains(x509VerifierSite, chains)
		switch c.Out.Verdict {
		case "admitted":
			if err != nil {
				t.Errorf("row %d: code refuses (%v), model admits: %+v", i, err, c.Chains)
			}
		case "noChain":
			if err == nil || errors.Is(err, ErrRSABelowFloor) {
				t.Errorf("row %d: code says %v, model says there is no chain to admit", i, err)
			}
		case "refused":
			child, issuer := fmt.Sprintf("CN=c%d", c.Out.Child), fmt.Sprintf("CN=c%d", c.Out.Issuer)
			switch {
			case err == nil:
				t.Errorf("row %d: code admits, model refuses link %d to %d: %+v", i, c.Out.Child, c.Out.Issuer, c.Chains)
			case !errors.Is(err, ErrRSABelowFloor):
				t.Errorf("row %d: refused with %v, not ErrRSABelowFloor", i, err)
			case !strings.Contains(err.Error(), child) || !strings.Contains(err.Error(), issuer):
				t.Errorf("row %d: refusal %q does not name the model's link %s to %s", i, err.Error(), child, issuer)
			}
		default:
			t.Fatalf("row %d: unknown verdict %q", i, c.Out.Verdict)
		}
		seen[c.Out.Verdict]++
	}
	for _, k := range []string{"admitted", "noChain", "refused"} {
		if seen[k] == 0 {
			t.Errorf("the table never reaches %s", k)
		}
	}
	t.Logf("%d rows: %v", len(v.RSAChains), seen)
}
