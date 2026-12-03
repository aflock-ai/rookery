//go:build go1.27

package pkcs7

// Fork-owned (TestifySec, #24619): RFC 9882 ML-DSA SignerInfo, produced and
// verified, and the attacks a verifier must refuse.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
)

var mldsaSets = []struct {
	name   string
	params mldsa.Parameters
	oid    asn1.ObjectIdentifier
}{
	{"ML-DSA-44", mldsa.MLDSA44(), OIDSignatureMLDSA44},
	{"ML-DSA-65", mldsa.MLDSA65(), OIDSignatureMLDSA65},
	{"ML-DSA-87", mldsa.MLDSA87(), OIDSignatureMLDSA87},
}

func mldsaKey(t *testing.T, p mldsa.Parameters) (*mldsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	if fips140.Version() == "v1.0.0" {
		// No ML-DSA key can exist. The refusal in that mode is
		// TestMLDSAFIPS140v100Child's to prove.
		t.Skip("ml-dsa is unavailable in the FIPS 140-3 module v1.0.0")
	}
	key, err := mldsa.GenerateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	return key, selfSigned(t, key)
}

// signMsg signs a message directly with k, as an attacker holding k could.
func signMsg(t *testing.T, k *mldsa.PrivateKey, opts crypto.SignerOpts) func([]byte) []byte {
	return func(msg []byte) []byte {
		sig, err := k.Sign(nil, msg, opts)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
}

func TestMLDSASignedDataRoundTrip(t *testing.T) {
	allowed := map[string][]asn1.ObjectIdentifier{
		"ML-DSA-44": {OIDDigestAlgorithmSHA256, OIDDigestAlgorithmSHA384, OIDDigestAlgorithmSHA512},
		"ML-DSA-65": {OIDDigestAlgorithmSHA384, OIDDigestAlgorithmSHA512},
		"ML-DSA-87": {OIDDigestAlgorithmSHA512},
	}
	for _, set := range mldsaSets {
		key, cert := mldsaKey(t, set.params)
		roots := x509.NewCertPool()
		roots.AddCert(cert)
		for _, digest := range allowed[set.name] {
			p7, err := Parse(signWith(t, cert, key, digest))
			if err != nil {
				t.Fatalf("%s/%s: parse: %v", set.name, digest, err)
			}
			si := p7.Signers[0]
			// RFC 9882 §3.3: "The signatureAlgorithm field MUST contain one of
			// the ML-DSA signature algorithm OIDs, and the parameters field
			// MUST be absent." Same for id-sha512 as digestAlgorithm.
			if !si.DigestEncryptionAlgorithm.Algorithm.Equal(set.oid) || len(si.DigestEncryptionAlgorithm.Parameters.FullBytes) != 0 ||
				!si.DigestAlgorithm.Algorithm.Equal(digest) || len(si.DigestAlgorithm.Parameters.FullBytes) != 0 {
				t.Fatalf("%s: SignerInfo algorithms %+v %+v", set.name, si.DigestEncryptionAlgorithm, si.DigestAlgorithm)
			}
			if err := p7.VerifyWithChain(roots); err != nil {
				t.Fatalf("%s/%s: verify with chain: %v", set.name, digest, err)
			}
			// Pure ML-DSA, empty context, over the DER of the signed
			// attributes (RFC 9882 §3.2).
			msg, err := marshalAttributes(si.AuthenticatedAttributes)
			if err != nil {
				t.Fatal(err)
			}
			if err := mldsa.Verify(key.PublicKey(), msg, si.EncryptedDigest, nil); err != nil {
				t.Fatalf("%s: signature is not pure ML-DSA over the signed attributes: %v", set.name, err)
			}
		}
	}
}

// RFC 9882 §3.3 Table 1: a digest weaker than the parameter set is refused,
// when signing and when verifying.
func TestMLDSARefusesUnsuitableDigest(t *testing.T) {
	cases := []struct {
		set    int
		digest asn1.ObjectIdentifier
	}{
		{1, OIDDigestAlgorithmSHA256}, // ML-DSA-65
		{2, OIDDigestAlgorithmSHA256}, // ML-DSA-87
		{2, OIDDigestAlgorithmSHA384},
	}
	for _, c := range cases {
		set := mldsaSets[c.set]
		key, cert := mldsaKey(t, set.params)
		sd, _ := NewSignedData(testContent)
		sd.SetDigestAlgorithm(c.digest)
		if err := sd.AddSigner(cert, key, SignerInfoConfig{}); err == nil || !strings.Contains(err.Error(), "Table 1") {
			t.Fatalf("%s with %s: signing err = %v, want a Table 1 refusal", set.name, c.digest, err)
		}
		// A SignerInfo carrying the weak digest and a valid signature over
		// it, made with the key directly, is refused on verify too.
		hash, _ := getHashForOID(c.digest)
		h := hash.New()
		h.Write(testContent)
		forged := rewrite(t, signWith(t, cert, key, OIDDigestAlgorithmSHA512), func(si *signerInfo) {
			si.DigestAlgorithm = pkix.AlgorithmIdentifier{Algorithm: c.digest}
			setMessageDigest(t, si, h.Sum(nil))
		}, signMsg(t, key, nil))
		if err := verifyDER(forged, nil); err == nil || !strings.Contains(err.Error(), "Table 1") {
			t.Fatalf("%s with %s: verify err = %v, want a Table 1 refusal", set.name, c.digest, err)
		}
	}
}

// RFC 9882 §3.3: without signed attributes the digestAlgorithm "MUST" be
// SHA-512 when signing and "MUST" be ignored when verifying.
func TestMLDSAWithoutSignedAttributes(t *testing.T) {
	key, cert := mldsaKey(t, mldsa.MLDSA65())
	sd, _ := NewSignedData(testContent)
	sd.SetDigestAlgorithm(OIDDigestAlgorithmSHA384)
	if err := sd.SignWithoutAttr(cert, key, SignerInfoConfig{}); err == nil || !strings.Contains(err.Error(), "SHA-512") {
		t.Fatalf("SignWithoutAttr with SHA-384: err = %v, want a SHA-512 refusal", err)
	}
	sd, _ = NewSignedData(testContent)
	sd.SetDigestAlgorithm(OIDDigestAlgorithmSHA512)
	if err := sd.SignWithoutAttr(cert, key, SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	der, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyDER(der, nil); err != nil {
		t.Fatalf("verify: %v", err)
	}
	p7, _ := Parse(der)
	if err := mldsa.Verify(key.PublicKey(), testContent, p7.Signers[0].EncryptedDigest, nil); err != nil {
		t.Fatalf("signature is not pure ML-DSA over the content: %v", err)
	}
	ignored := rewrite(t, der, func(si *signerInfo) {
		si.DigestAlgorithm = pkix.AlgorithmIdentifier{Algorithm: OIDDigestAlgorithmSHA256}
	}, nil)
	if err := verifyDER(ignored, nil); err != nil {
		t.Fatalf("verify with an ignored digestAlgorithm: %v", err)
	}
}

// The attacks: every one of these carries a signature made by the real key
// (or a byte-level edit of one) and must not verify.
func TestMLDSAVerifyRefusesForgeries(t *testing.T) {
	key44, cert44 := mldsaKey(t, mldsa.MLDSA44())
	key65, cert65 := mldsaKey(t, mldsa.MLDSA65())
	good44 := signWith(t, cert44, key44, OIDDigestAlgorithmSHA512)
	good65 := signWith(t, cert65, key65, OIDDigestAlgorithmSHA512)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	goodEC := signWith(t, selfSigned(t, ecKey), ecKey, OIDDigestAlgorithmSHA256)
	for _, der := range [][]byte{good44, good65, goodEC} {
		if err := verifyDER(der, nil); err != nil {
			t.Fatalf("control: %v", err)
		}
	}
	oid := func(o asn1.ObjectIdentifier) func(*signerInfo) {
		return func(si *signerInfo) { si.DigestEncryptionAlgorithm.Algorithm = o }
	}
	sig := func(edit func([]byte) []byte) func(*signerInfo) {
		return func(si *signerInfo) { si.EncryptedDigest = edit(append([]byte{}, si.EncryptedDigest...)) }
	}
	cases := []struct {
		name string
		der  []byte
	}{
		{"non-empty ML-DSA context", rewrite(t, good65, nil, signMsg(t, key65, &mldsa.Options{Context: "pkcs7"}))},
		{"one-byte context", rewrite(t, good65, nil, signMsg(t, key65, &mldsa.Options{Context: "\x00"}))},
		{"pre-hashed attributes presented as pure", rewrite(t, good65, nil, func(msg []byte) []byte {
			sum := sha512.Sum512(msg)
			return signMsg(t, key65, nil)(sum[:])
		})},
		{"ML-DSA-44 key under the ML-DSA-65 OID", rewrite(t, good44, oid(OIDSignatureMLDSA65), nil)},
		{"ML-DSA-65 key under the ML-DSA-44 OID", rewrite(t, good65, oid(OIDSignatureMLDSA44), nil)},
		{"ML-DSA-65 key under the ML-DSA-87 OID", rewrite(t, good65, oid(OIDSignatureMLDSA87), nil)},
		{"ECDSA certificate under an ML-DSA OID", rewrite(t, goodEC, oid(OIDSignatureMLDSA44), nil)},
		{"ML-DSA certificate under ecdsa-with-SHA512", rewrite(t, good65, oid(OIDDigestAlgorithmECDSASHA512), nil)},
		{"unassigned sigAlgs 20 OID", rewrite(t, good65, oid(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}), nil)},
		{"NULL signatureAlgorithm parameters", rewrite(t, good65, func(si *signerInfo) {
			si.DigestEncryptionAlgorithm.Parameters = asn1.NullRawValue
		}, nil)},
		{"NULL digestAlgorithm parameters", rewrite(t, good65, func(si *signerInfo) {
			si.DigestAlgorithm.Parameters = asn1.NullRawValue
		}, nil)},
		{"truncated signature", rewrite(t, good65, sig(func(s []byte) []byte { return s[:len(s)-1] }), nil)},
		{"extended signature", rewrite(t, good65, sig(func(s []byte) []byte { return append(s, 0) }), nil)},
		{"empty signature", rewrite(t, good65, sig(func([]byte) []byte { return nil }), nil)},
		{"flipped signature bit", rewrite(t, good65, sig(func(s []byte) []byte { s[10] ^= 1; return s }), nil)},
		{"SHAKE256 digest (not computed here)", rewrite(t, good65, func(si *signerInfo) {
			si.DigestAlgorithm.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 12}
		}, signMsg(t, key65, nil))},
		{"message-digest attribute not the content's, re-signed", rewrite(t, good65, func(si *signerInfo) {
			setMessageDigest(t, si, make([]byte, 64))
		}, signMsg(t, key65, nil))},
	}
	for _, c := range cases {
		if err := verifyDER(c.der, nil); err == nil {
			t.Errorf("%s: verified, want refusal", c.name)
		}
	}
}
