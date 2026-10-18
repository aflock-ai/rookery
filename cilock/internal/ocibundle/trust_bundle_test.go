// jade:ring local

// Copyright 2026 TestifySec, Inc.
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

package ocibundle

// The hosted platform's VSA (docs/design/planned/kyverno-keyless-platform-vsa.md
// §5 item 2): its leaf is issued by "TestifySec Platform Fulcio CA", an
// intermediate under the platform root, and both ride in
// signatures[].intermediates. A v0.3 bundle cannot carry them, so attach may
// leave one out only when the trust bundle the verifier will be given holds it
// byte for byte (cilock-oci-attach.md §8b point 2).

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/stretchr/testify/require"
)

const platformCA = "TestifySec Platform Fulcio CA"

func intermediateCA(t *testing.T, name string, parent *ca, serial int64) *ca {
	t.Helper()
	key := newKey(t)
	return &ca{cert: issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name, Organization: []string{"TestifySec"}},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true,
	}, parent, &key.PublicKey), key: key}
}

// platformVSA signs a PASSED VSA the way the hosted platform does: a
// ten-minute leaf from the intermediate, and the chain (intermediate, root)
// filed as intermediates, plus one RFC 3161 token.
func platformVSA(t *testing.T, inter, rootCA *ca, tsa *fixedTimeTSA, notBefore time.Time) dsse.Envelope {
	t.Helper()
	issuerExt, err := asn1.MarshalWithParams(applianceIssuer, "utf8")
	require.NoError(t, err)
	key := newKey(t)
	leaf := issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(30), NotBefore: notBefore, NotAfter: notBefore.Add(10 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		EmailAddresses:  []string{applianceSAN},
		ExtraExtensions: []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerExt}},
	}, inter, &key.PublicKey)
	base, err := cryptoutil.NewSigner(key)
	require.NoError(t, err)
	signer, err := cryptoutil.NewX509Signer(base, leaf, []*x509.Certificate{inter.cert, rootCA.cert}, nil)
	require.NoError(t, err)
	stmt, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": "image", "digest": map[string]string{"sha256": subjectHex}}},
		"predicateType": "https://slsa.dev/verification_summary/v1",
		"predicate":     map[string]any{"verificationResult": "PASSED"},
	})
	require.NoError(t, err)
	env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader(stmt),
		dsse.SignWithSigners(signer), dsse.SignWithTimestampers(tsa))
	require.NoError(t, err)
	require.Len(t, env.Signatures[0].Intermediates, 2, "the hosted platform's shape: intermediate and root")
	return env
}

type chainMaterial struct {
	root.BaseTrustedMaterial
	rootCert *x509.Certificate
	inters   []*x509.Certificate
	tsa      *fixedTimeTSA
}

func (m *chainMaterial) FulcioCertificateAuthorities() []root.CertificateAuthority {
	return []root.CertificateAuthority{&root.FulcioCertificateAuthority{Root: m.rootCert, Intermediates: m.inters, ValidityPeriodStart: m.rootCert.NotBefore}}
}

func (m *chainMaterial) TimestampingAuthorities() []root.TimestampingAuthority {
	return []root.TimestampingAuthority{&root.SigstoreTimestampingAuthority{
		Root: m.tsa.ca.cert, Leaf: m.tsa.leaf, ValidityPeriodStart: m.tsa.ca.cert.NotBefore,
	}}
}

func pemBundle(certs ...*x509.Certificate) []byte {
	b := make([]byte, 0, 1024*len(certs))
	for _, c := range certs {
		b = append(b, pemCert(c)...)
	}
	return b
}

func mustTrustBundle(t *testing.T, p []byte) *TrustBundle {
	t.Helper()
	tb, err := ParseTrustBundle(p)
	require.NoError(t, err)
	return tb
}

func TestTrustBundleLetsThePlatformChainBeOmittedAndStillVerify(t *testing.T) {
	signedAt := time.Now().Add(-30 * time.Minute)
	rootCA := selfSignedCA(t, "TestifySec Platform Root")
	inter := intermediateCA(t, platformCA, rootCA, 20)
	tsa := newFixedTimeTSA(t, signedAt.Add(time.Minute))
	env := platformVSA(t, inter, rootCA, tsa, signedAt)

	_, err := FromEnvelope(env)
	require.ErrorContains(t, err, platformCA, "without a trust bundle the real intermediate is still refused")

	for name, tb := range map[string][]byte{
		"intermediate and root": pemBundle(inter.cert, rootCA.cert),
		"intermediate only (the root is self-signed and omitted as before)": pemBundle(inter.cert),
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := FromEnvelopeWith(env, Options{TrustBundle: mustTrustBundle(t, tb)})
			require.NoError(t, err)

			var b bundle.Bundle
			require.NoError(t, b.UnmarshalJSON(raw))
			v, err := verify.NewVerifier(&chainMaterial{rootCert: rootCA.cert, inters: []*x509.Certificate{inter.cert}, tsa: tsa}, verify.WithSignedTimestamps(1))
			require.NoError(t, err)
			id, err := verify.NewShortCertificateIdentity(applianceIssuer, "", applianceSAN, "")
			require.NoError(t, err)
			digest, err := hex.DecodeString(subjectHex)
			require.NoError(t, err)
			_, err = v.Verify(&b, verify.NewPolicy(verify.WithArtifactDigest("sha256", digest), verify.WithCertificateIdentity(id)))
			require.NoError(t, err, "a verifier holding the bundle's CAs builds the chain the envelope carried, after the leaf expired")

			back, err := ToEnvelope(raw)
			require.NoError(t, err)
			require.Equal(t, env.Signatures[0].Signature, back.Signatures[0].Signature)
			require.Equal(t, env.Signatures[0].Certificate, back.Signatures[0].Certificate)
			require.Equal(t, env.Signatures[0].Timestamps, back.Signatures[0].Timestamps)
		})
	}
}

// Every case here would drop a certificate the verifier cannot be shown to
// hold. Each must refuse, naming the certificate, never convert.
func TestTrustBundleRefusesWhatItDoesNotHoldByteForByte(t *testing.T) {
	signedAt := time.Now().Add(-time.Minute)
	rootCA := selfSignedCA(t, "TestifySec Platform Root")
	inter := intermediateCA(t, platformCA, rootCA, 20)
	env := platformVSA(t, inter, rootCA, newFixedTimeTSA(t, signedAt), signedAt)

	// Same subject, same issuer, same key, another serial: a re-issue.
	reissued := &ca{cert: issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(21), Subject: inter.cert.Subject,
		NotBefore: inter.cert.NotBefore, NotAfter: inter.cert.NotAfter,
		KeyUsage: inter.cert.KeyUsage, IsCA: true, BasicConstraintsValid: true,
	}, rootCA, &inter.key.PublicKey)}
	// The same DER with one byte of the signature flipped: still parses.
	flippedDER := append([]byte(nil), inter.cert.Raw...)
	flippedDER[len(flippedDER)-1] ^= 0x01
	flipped, err := x509.ParseCertificate(flippedDER)
	require.NoError(t, err)
	// Same subject, another key.
	otherKey := intermediateCA(t, platformCA, rootCA, 20)
	// Another CA entirely.
	stranger := intermediateCA(t, "Some Other CA", rootCA, 22)

	refused := func(name string, tb []byte) {
		t.Run(name, func(t *testing.T) {
			_, err := FromEnvelopeWith(env, Options{TrustBundle: mustTrustBundle(t, tb)})
			require.ErrorContains(t, err, platformCA)
			require.ErrorContains(t, err, "trust bundle")
		})
	}
	refused("a re-issue of the intermediate", pemBundle(reissued.cert, rootCA.cert))
	refused("the intermediate with one byte flipped", pemBundle(flipped, rootCA.cert))
	refused("same subject, another key", pemBundle(otherKey.cert, rootCA.cert))
	refused("only the root", pemBundle(rootCA.cert))
	refused("a different CA", pemBundle(stranger.cert, rootCA.cert))

	t.Run("one of two intermediates is held", func(t *testing.T) {
		e := env
		e.Signatures = []dsse.Signature{env.Signatures[0]}
		e.Signatures[0].Intermediates = [][]byte{pemCert(inter.cert), pemCert(stranger.cert)}
		_, err := FromEnvelopeWith(e, Options{TrustBundle: mustTrustBundle(t, pemBundle(inter.cert))})
		require.ErrorContains(t, err, "Some Other CA")
	})
}

func TestParseTrustBundleRefusesAnythingButCACertificates(t *testing.T) {
	rootCA := selfSignedCA(t, "TestifySec Platform Root")
	good := pemCert(rootCA.cert)
	leafKey := newKey(t)
	leaf := issue(t, &x509.Certificate{
		SerialNumber: big.NewInt(40), Subject: pkix.Name{CommonName: "a leaf"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}, rootCA, &leafKey.PublicKey)
	pubDER, err := x509.MarshalPKIXPublicKey(&leafKey.PublicKey)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		pem  []byte
		want string
	}{
		"empty":                    {nil, "no certificates"},
		"whitespace":               {[]byte(" \n\t\n"), "no certificates"},
		"garbage":                  {[]byte("not a certificate at all"), "no certificates"},
		"a public key block":       {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), `"PUBLIC KEY"`},
		"a block that is not DER":  {pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}), "parse"},
		"a leaf, not a CA":         {pemCert(leaf), "a leaf"},
		"a good CA then garbage":   {append(append([]byte(nil), good...), []byte("trailing junk")...), "after the last certificate"},
		"a truncated second block": {append(append([]byte(nil), good...), good[:len(good)/2]...), "after the last certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseTrustBundle(tc.pem)
			require.ErrorContains(t, err, tc.want)
		})
	}

	tb, err := ParseTrustBundle(append(append([]byte("# platform root\n"), good...), '\n'))
	require.NoError(t, err, "a comment before a block and a trailing newline are what PEM bundles look like")
	require.True(t, tb.holds(rootCA.cert.Raw))
}
