package evidenceseal

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	_ "embed" // pinned TSA roots
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

// TSA is one external timestamp authority the seal trusts.
type TSA struct {
	Name string
	URL  string
	// RootSHA256 is the SHA-256 of the pinned self-signed root's DER.
	RootSHA256 string
	// RootPEM is the pinned root; the production list embeds it from tsaroots/.
	RootPEM []byte
}

// TSAs are the external RSA timestamp authorities a seal asks, probed and
// pinned 2026-12-02 (docs/design/planned/evidence-seal.md, External TSAs).
var TSAs = []TSA{
	{Name: "digicert", URL: "http://timestamp.digicert.com", RootSHA256: "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988", RootPEM: digicertRoot},
	{Name: "sectigo", URL: "http://timestamp.sectigo.com", RootSHA256: "4941b001b8a97e961b7817c9d9e960ec4b056bfc915a8c1aabf6ef6b3ac046a5", RootPEM: sectigoRoot},
}

var (
	//go:embed tsaroots/digicert-trusted-root-g4.pem
	digicertRoot []byte
	//go:embed tsaroots/sectigo-public-time-stamping-root-r46.pem
	sectigoRoot []byte
)

// root parses the TSA's pinned root and holds it to RootSHA256.
func (t TSA) root() (*x509.Certificate, error) {
	b, _ := pem.Decode(t.RootPEM)
	if b == nil {
		return nil, fmt.Errorf("tsa %s: root is not PEM", t.Name)
	}
	if sum := sha256.Sum256(b.Bytes); hex.EncodeToString(sum[:]) != t.RootSHA256 {
		return nil, fmt.Errorf("tsa %s: embedded root does not match its pin", t.Name)
	}
	return x509.ParseCertificate(b.Bytes)
}

func tsaByName(name string) (TSA, error) {
	for _, t := range TSAs {
		if t.Name == name {
			return t, nil
		}
	}
	return TSA{}, fmt.Errorf("tsa %q is not pinned", name)
}

// TimestampRequest is the DER RFC 3161 request for message: SHA-384
// imprint, certificates requested, with the caller's nonce.
func TimestampRequest(message []byte) ([]byte, error) {
	d := sha512.Sum384(message)
	return (&timestamp.Request{HashAlgorithm: crypto.SHA384, HashedMessage: d[:], Certificates: true}).Marshal()
}

// TokenFromResponse returns the TimeStampToken inside a TSA's DER response,
// refusing a non-granted status.
func TokenFromResponse(resp []byte) ([]byte, error) {
	ts, err := timestamp.ParseResponse(resp)
	if err != nil {
		return nil, err
	}
	return ts.RawToken, nil
}

// VerifyToken checks one RFC 3161 token from the named pinned TSA over
// message and returns its time. The token counts only if its CMS signature
// verifies, its signer has the timeStamping EKU and chains to the pinned
// root at the token's time, every certificate on that chain is RSA of at
// least MinRSABits, and its imprint is SHA-384(message).
func VerifyToken(tsaName string, token, message []byte) (time.Time, error) {
	t, err := tsaByName(tsaName)
	if err != nil {
		return time.Time{}, err
	}
	root, err := t.root()
	if err != nil {
		return time.Time{}, err
	}
	ts, err := timestamp.Parse(token)
	if err != nil {
		return time.Time{}, fmt.Errorf("tsa %s: %w", t.Name, err)
	}
	d := sha512.Sum384(message)
	if ts.HashAlgorithm != crypto.SHA384 || !bytes.Equal(ts.HashedMessage, d[:]) {
		return time.Time{}, fmt.Errorf("tsa %s: token imprint is not SHA-384 of the seal signature", t.Name)
	}
	p7, err := pkcs7.Parse(token)
	if err != nil {
		return time.Time{}, err
	}
	signer := p7.GetOnlySigner()
	if signer == nil {
		return time.Time{}, fmt.Errorf("tsa %s: token needs exactly one signer with its certificate", t.Name)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	inter := x509.NewCertPool()
	for _, c := range p7.Certificates {
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: ts.Time, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}}
	if err = p7.VerifyWithOpts(opts); err != nil {
		return time.Time{}, fmt.Errorf("tsa %s: %w", t.Name, err)
	}
	chains, err := signer.Verify(opts)
	if err != nil {
		return time.Time{}, fmt.Errorf("tsa %s: %w", t.Name, err)
	}
	for _, chain := range chains {
		if err := allRSA(chain); err != nil {
			return time.Time{}, fmt.Errorf("tsa %s: %w", t.Name, err)
		}
	}
	return ts.Time, nil
}

func allRSA(chain []*x509.Certificate) error {
	for _, c := range chain {
		k, ok := c.PublicKey.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("certificate %q has a %T key, want RSA", c.Subject.CommonName, c.PublicKey)
		}
		if k.N.BitLen() < MinRSABits {
			return fmt.Errorf("certificate %q is RSA-%d, want at least %d", c.Subject.CommonName, k.N.BitLen(), MinRSABits)
		}
	}
	if len(chain) == 0 {
		return errors.New("empty chain")
	}
	return nil
}
