// jade:ring local

package cryptoutil

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

// A PIV signature certificate from an enterprise PKI carries emailProtection
// or a document-signing EKU, not codeSigning. Its root may declare those
// (docs/design/planned/cilock-piv-pki-roots.md §4.1); no other root's leaf
// gains anything.

var (
	ekuEmail = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 4}
	ekuMSDoc = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 10, 3, 12}
)

type ekuCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func ekuIssue(t *testing.T, tmpl *x509.Certificate, parent *ekuCA) ekuCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(time.Hour)
	issuer, signer := tmpl, key
	if parent != nil {
		issuer, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ekuCA{cert: cert, key: key}
}

func ekuCATemplate(name string, eku ...x509.ExtKeyUsage) *x509.Certificate {
	return &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: eku,
	}
}

func ekuLeaf(t *testing.T, issuer ekuCA, known []x509.ExtKeyUsage, unknown []asn1.ObjectIdentifier) ekuCA {
	return ekuLeafKU(t, issuer, x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment, known, unknown)
}

func ekuLeafKU(t *testing.T, issuer ekuCA, ku x509.KeyUsage, known []x509.ExtKeyUsage, unknown []asn1.ObjectIdentifier) ekuCA {
	return ekuIssue(t, &x509.Certificate{
		Subject:  pkix.Name{CommonName: "DOE.JANE.Q.1234567890"},
		KeyUsage: ku, ExtKeyUsage: known, UnknownExtKeyUsage: unknown,
	}, &issuer)
}

func ekuVerify(t *testing.T, leaf ekuCA, inter, root, other *x509.Certificate, opts ...X509VerifierOption) error {
	t.Helper()
	body := []byte("approval")
	digest, err := Digest(bytes.NewReader(body), crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := leaf.key.Sign(rand.Reader, digest, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewX509Verifier(leaf.cert, []*x509.Certificate{inter}, []*x509.Certificate{root, other}, time.Now(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	return v.Verify(bytes.NewReader(body), sig)
}

func TestLeafExtKeyUsageAllowance(t *testing.T) {
	root := ekuIssue(t, ekuCATemplate("pki root"), nil)
	other := ekuIssue(t, ekuCATemplate("other root"), nil)
	inter := ekuIssue(t, ekuCATemplate("pki id ca"), &root)

	leaves := map[string]ekuCA{
		"none":        ekuLeaf(t, inter, nil, nil),
		"codeSigning": ekuLeaf(t, inter, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, nil),
		"email":       ekuLeaf(t, inter, []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}, nil),
		"serverAuth":  ekuLeaf(t, inter, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil),
		"msdoc":       ekuLeaf(t, inter, nil, []asn1.ObjectIdentifier{ekuMSDoc}),
		"email+msdoc": ekuLeaf(t, inter, []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}, []asn1.ObjectIdentifier{ekuMSDoc}),
		// Go's codeSigning check admits a leaf carrying anyExtendedKeyUsage, with or
		// without an allowance, as before.
		"anyEKU": ekuLeaf(t, inter, []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, nil),
		// An encryption-only S/MIME certificate is no signing leaf under any
		// allowance: its keyUsage asserts no digitalSignature (checkSigningLeaf).
		"email, encryption only": ekuLeafKU(t, inter, x509.KeyUsageKeyEncipherment, []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}, nil),
	}
	declarations := map[string][]asn1.ObjectIdentifier{
		"undeclared": nil,
		"email":      {ekuEmail},
		"msdoc":      {ekuMSDoc},
	}
	accept := map[string]map[string]bool{
		"undeclared": {"none": true, "codeSigning": true, "anyEKU": true},
		"email":      {"none": true, "codeSigning": true, "anyEKU": true, "email": true, "email+msdoc": true},
		"msdoc":      {"none": true, "codeSigning": true, "anyEKU": true, "msdoc": true, "email+msdoc": true},
	}
	for dname, oids := range declarations {
		for lname, leaf := range leaves {
			var opts []X509VerifierOption
			if oids != nil {
				opts = append(opts, WithLeafExtKeyUsages(root.cert, oids...))
			}
			err := ekuVerify(t, leaf, inter.cert, root.cert, other.cert, opts...)
			if got := err == nil; got != accept[dname][lname] {
				t.Errorf("root declares %s, leaf EKU %s: accepted=%v, want %v (%v)", dname, lname, got, accept[dname][lname], err)
			}
		}
	}

	email := leaves["email"]
	// Another root's declaration gives this root's leaf nothing.
	if err := ekuVerify(t, email, inter.cert, root.cert, other.cert, WithLeafExtKeyUsages(other.cert, ekuEmail)); err == nil {
		t.Error("a declaration on another root admitted the leaf")
	}
	// A declaration for a root the verifier does not trust makes it no anchor.
	v, err := NewX509Verifier(email.cert, []*x509.Certificate{inter.cert}, []*x509.Certificate{other.cert}, time.Now(), WithLeafExtKeyUsages(root.cert, ekuEmail))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.verifyChain(); err == nil {
		t.Error("a declaration turned an untrusted root into a trust anchor")
	}
	if err := v.BelongsToRoot(root.cert); err == nil {
		t.Error("BelongsToRoot admitted an untrusted declaring root")
	}

	// BelongsToRoot honours only the asked root's own declaration.
	v, err = NewX509Verifier(email.cert, []*x509.Certificate{inter.cert}, []*x509.Certificate{root.cert, other.cert}, time.Now(), WithLeafExtKeyUsages(root.cert, ekuEmail))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.BelongsToRoot(root.cert); err != nil {
		t.Errorf("BelongsToRoot(declaring root): %v", err)
	}
	if err := v.BelongsToRoot(other.cert); err == nil {
		t.Error("BelongsToRoot(other root) admitted a leaf that does not chain to it")
	}
}

// An issuing CA whose own EKU does not permit the declared purpose stops it,
// as Go nests codeSigning.
func TestLeafExtKeyUsageNestsThroughCA(t *testing.T) {
	root := ekuIssue(t, ekuCATemplate("pki root"), nil)
	other := ekuIssue(t, ekuCATemplate("other root"), nil)
	for _, c := range []struct {
		name   string
		caEKU  []x509.ExtKeyUsage
		accept bool
	}{
		{"ca without EKU", nil, true},
		{"ca with emailProtection", []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}, true},
		{"ca with anyEKU", []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, true},
		{"ca with serverAuth only", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false},
	} {
		inter := ekuIssue(t, ekuCATemplate("pki id ca", c.caEKU...), &root)
		leaf := ekuLeaf(t, inter, []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}, nil)
		err := ekuVerify(t, leaf, inter.cert, root.cert, other.cert, WithLeafExtKeyUsages(root.cert, ekuEmail))
		if got := err == nil; got != c.accept {
			t.Errorf("%s: accepted=%v, want %v (%v)", c.name, got, c.accept, err)
		}
	}
}

func TestParseExtKeyUsageOIDs(t *testing.T) {
	got, err := ParseExtKeyUsageOIDs([]string{"1.3.6.1.5.5.7.3.4", "1.3.6.1.4.1.311.10.3.12"})
	if err != nil || len(got) != 2 || !got[0].Equal(ekuEmail) || !got[1].Equal(ekuMSDoc) {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", "1", "1..3", "1.3.", ".1.3", "a.b", "1.3.06", "3.1", "1.40", "-1.3", "1.3.6.1.5.5.7.3.4 ", "99999999999999999999.1"} {
		if _, err := ParseExtKeyUsageOIDs([]string{bad}); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	if _, err := ParseExtKeyUsageOIDs([]string{"1.3.6.1.5.5.7.3.4", "1.3.6.1.5.5.7.3.4"}); err == nil {
		t.Error("a repeated OID parsed")
	}
}
