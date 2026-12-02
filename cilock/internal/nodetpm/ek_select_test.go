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

// jade:ring local

package nodetpm

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	rsaEK  = nodeevidence.EKKeyRSA2048
	p256EK = nodeevidence.EKKeyECCNistP256
	p384EK = nodeevidence.EKKeyECCNistP384
)

// specCertIndex is where TCG EK Credential Profile 2.6 puts each template's
// certificate, written out from the spec text: §2.2.2.4 "0x01c00002 RSA 2048
// EK Certificate", "0x01c0000a ECC NIST P256 EK Certificate"; §2.2.2.5.1
// "0x01c00016 ECC NIST P384 EK Certificate (H-3)".
var specCertIndex = map[string]tpm2.TPMHandle{rsaEK: 0x01c00002, p256EK: 0x01c0000a, p384EK: 0x01c00016}

// certFor is a manufacturer-style certificate for key, signed by a throwaway CA.
func certFor(t *testing.T, key crypto.PublicKey) []byte {
	t.Helper()
	ca := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "test EK"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<32, 0),
	}
	return must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, key, ca))(t)
}

// ekPub is the public key of this TPM's EK of keyType.
func ekPub(t *testing.T, tpm transport.TPM, keyType string) crypto.PublicKey {
	t.Helper()
	ek := must(CreateEK(tpm, keyType))(t)
	defer Flush(tpm, ek)
	return must(tpm2.Pub(ek.Public))(t)
}

// provisionEK writes, at keyType's spec index, the certificate of this
// TPM's own EK of that type, and returns it.
func provisionEK(t *testing.T, tpm transport.TPM, keyType string) []byte {
	t.Helper()
	der := certFor(t, ekPub(t, tpm, keyType))
	provisionAt(t, tpm, specCertIndex[keyType], der)
	return der
}

func selectEK(t *testing.T, tpm transport.TPM, want string) (*SelectedEK, error) {
	t.Helper()
	sel, err := SelectEK(tpm, want)
	if err == nil {
		Flush(tpm, sel.EK)
	}
	return sel, err
}

// The certificate indexes are the spec's, not a guess.
func TestEKCertIndexesAreTheProfiles(t *testing.T) {
	if len(ekCertIndexes) != len(specCertIndex) {
		t.Fatalf("ekCertIndexes names %d types, the spec list %d", len(ekCertIndexes), len(specCertIndex))
	}
	for kt, want := range specCertIndex {
		if got := ekCertIndexes[kt]; got != want {
			t.Errorf("%s certificate index %#x, want %#x", kt, got, want)
		}
	}
}

// A TPM holding one template's certificate is used with that template, by
// default and when asked for it, and its certificate is the one sent. Asked
// for a template it holds no certificate for, it refuses.
func TestSelectEKUsesTheTemplateWhoseCertificateTheTPMHolds(t *testing.T) {
	for _, kt := range []string{rsaEK, p256EK, p384EK} {
		t.Run(kt, func(t *testing.T) {
			tpm := openTestTPM(t)
			der := provisionEK(t, tpm, kt)
			for _, want := range []string{"", kt} {
				sel, err := selectEK(t, tpm, want)
				if err != nil {
					t.Fatalf("SelectEK(%q): %v", want, err)
				}
				if sel.KeyType != kt || !bytes.Equal(sel.CertDER, der) {
					t.Fatalf("SelectEK(%q) = %s with %d-byte cert, want %s with its certificate", want, sel.KeyType, len(sel.CertDER), kt)
				}
				if got := must(tpm2.Pub(sel.EK.Public))(t); !got.(interface{ Equal(crypto.PublicKey) bool }).Equal(ekPub(t, tpm, kt)) {
					t.Fatalf("SelectEK(%q) returned an EK that is not the %s EK", want, kt)
				}
			}
			for _, other := range []string{rsaEK, p256EK, p384EK} {
				if other == kt {
					continue
				}
				if _, err := selectEK(t, tpm, other); !errors.Is(err, ErrNoEKCert) {
					t.Fatalf("SelectEK(%s) on a TPM with only a %s certificate = %v, want ErrNoEKCert", other, kt, err)
				}
			}
		})
	}
}

// The RSA control: a TPM with only an L-1 certificate keeps the RSA EK it
// always used.
func TestSelectEKOnlyRSACertificateKeepsRSA(t *testing.T) {
	tpm := openTestTPM(t)
	der := provisionEK(t, tpm, rsaEK)
	sel, err := selectEK(t, tpm, "")
	if err != nil || sel.KeyType != rsaEK || !bytes.Equal(sel.CertDER, der) {
		t.Fatalf("SelectEK on an RSA-only TPM = %+v, %v; want rsa-2048 with its certificate", sel, err)
	}
}

// With every certificate present the default is the strongest: P-384, then
// P-256, so a node meets a verifier policy that requires ECC when it can.
func TestSelectEKPrefersECC(t *testing.T) {
	tpm := openTestTPM(t)
	provisionEK(t, tpm, rsaEK)
	provisionEK(t, tpm, p256EK)
	if sel, err := selectEK(t, tpm, ""); err != nil || sel.KeyType != p256EK {
		t.Fatalf("SelectEK with L-1 and L-2 certificates = %+v, %v; want ecc-nist-p256", sel, err)
	}
	provisionEK(t, tpm, p384EK)
	if sel, err := selectEK(t, tpm, ""); err != nil || sel.KeyType != p384EK {
		t.Fatalf("SelectEK with every certificate = %+v, %v; want ecc-nist-p384", sel, err)
	}
	if sel, err := selectEK(t, tpm, rsaEK); err != nil || sel.KeyType != rsaEK {
		t.Fatalf("SelectEK(rsa-2048) with every certificate = %+v, %v; want rsa-2048", sel, err)
	}
}

// A TPM with no EK certificate at all (swtpm unprovisioned, NitroTPM, many
// fTPMs) defaults to RSA, as before, and may be asked for any template: its
// EK is trusted from outside the TPM (an approver, or EC2's EK API), never
// from a certificate.
func TestSelectEKWithoutCertificates(t *testing.T) {
	tpm := openTestTPM(t)
	if sel, err := selectEK(t, tpm, ""); err != nil || sel.KeyType != rsaEK || sel.CertDER != nil {
		t.Fatalf("SelectEK on a TPM with no certificate = %+v, %v; want rsa-2048 without one", sel, err)
	}
	for _, kt := range []string{rsaEK, p256EK, p384EK} {
		if sel, err := selectEK(t, tpm, kt); err != nil || sel.KeyType != kt || sel.CertDER != nil {
			t.Fatalf("SelectEK(%s) on a TPM with no certificate = %+v, %v", kt, sel, err)
		}
	}
}

// A certificate whose key is not the EK the template makes is refused, never
// sent: another key of the same curve, the other template's EK, and bytes
// that are no certificate. The TPM is left with no EK loaded.
func TestSelectEKRefusesACertificateThatIsNotTheEK(t *testing.T) {
	stranger := must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))(t)
	for name, c := range map[string]struct {
		kt   string
		cert func(*testing.T, transport.TPM) []byte
	}{
		"another P-384 key":             {p384EK, func(t *testing.T, _ transport.TPM) []byte { return certFor(t, &stranger.PublicKey) }},
		"the RSA EK at the P-256 index": {p256EK, func(t *testing.T, tpm transport.TPM) []byte { return certFor(t, ekPub(t, tpm, rsaEK)) }},
		"not DER":                       {p384EK, func(*testing.T, transport.TPM) []byte { return bytes.Repeat([]byte{0xff}, 32) }},
	} {
		t.Run(name, func(t *testing.T) {
			tpm := openTestTPM(t)
			provisionAt(t, tpm, specCertIndex[c.kt], c.cert(t, tpm))
			for _, want := range []string{"", c.kt} {
				if sel, err := selectEK(t, tpm, want); err == nil {
					t.Fatalf("SelectEK(%q) accepted a certificate that is not the EK: %+v", want, sel)
				}
			}
			handles := must(tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: uint32(tpm2.TPMHTTransient) << 24, PropertyCount: 8}.Execute(tpm))(t)
			if h := must(handles.CapabilityData.Data.Handles())(t); len(h.Handle) != 0 {
				t.Fatalf("a refused selection left %d transient objects loaded", len(h.Handle))
			}
		})
	}
}

// An unknown key type is refused before the TPM is asked.
func TestSelectEKRefusesAnUnknownKeyType(t *testing.T) {
	for _, kt := range []string{"ecc-sec-p384", "rsa-3072", "ECC-NIST-P384", "ecc-nist-p521"} {
		if _, err := SelectEK(nil, kt); !errors.Is(err, ErrNotEK) {
			t.Fatalf("SelectEK(%q) = %v, want ErrNotEK", kt, err)
		}
	}
}

// Every certificate index of the profile counts as "this TPM holds an EK
// certificate", not just the three a node uses: a TPM provisioned only at
// H-2 (0x01c00014) cannot be asked for an uncertified P-384 EK, and keeps
// the RSA EK by default. Indexes that are no certificate (an L-2 template,
// the chain range, odd high-range indexes) do not count.
func TestSelectEKCountsEveryProfileCertificateIndex(t *testing.T) {
	for _, c := range []struct {
		index tpm2.TPMHandle
		cert  bool
	}{
		{0x01c00012, true}, {0x01c00014, true}, {0x01c00018, true}, {0x01c00042, true}, {0x01c07ffe, true},
		{0x01c0000c, false}, {0x01c00013, false}, {0x01c00100, false}, {0x01c001fe, false}, {0x01c08000, false},
	} {
		tpm := openTestTPM(t)
		provisionAt(t, tpm, c.index, []byte{0x30, 0x00})
		_, err := selectEK(t, tpm, p384EK)
		if c.cert != errors.Is(err, ErrNoEKCert) {
			t.Errorf("index %#x only: SelectEK(ecc-nist-p384) = %v; want refused %v", uint32(c.index), err, c.cert)
		}
		if sel, err := selectEK(t, tpm, ""); err != nil || sel.KeyType != rsaEK || sel.CertDER != nil {
			t.Errorf("index %#x only: SelectEK default = %+v, %v; want rsa-2048 without a certificate", uint32(c.index), sel, err)
		}
	}
}

// A node that enrolled with an EK keeps it whatever certificates the TPM
// holds: a node enrolled with RSA on a TPM holding only a P-256 certificate
// still presents RSA after the upgrade. A held certificate is still sent,
// and refused when it is not the EK.
func TestEnrolledEKNeedsNoCertificate(t *testing.T) {
	tpm := openTestTPM(t)
	der := provisionEK(t, tpm, p256EK)
	for kt, wantCert := range map[string][]byte{rsaEK: nil, p384EK: nil, p256EK: der} {
		sel, err := EnrolledEK(tpm, kt)
		if err != nil || sel.KeyType != kt || !bytes.Equal(sel.CertDER, wantCert) {
			t.Fatalf("EnrolledEK(%s) = %+v, %v", kt, sel, err)
		}
		Flush(tpm, sel.EK)
	}
	provisionAt(t, tpm, specCertIndex[rsaEK], certFor(t, ekPub(t, tpm, p384EK)))
	if sel, err := EnrolledEK(tpm, rsaEK); err == nil {
		Flush(tpm, sel.EK)
		t.Fatal("EnrolledEK sent an L-1 certificate whose key is not the RSA EK")
	}
	for _, kt := range []string{"", "ecc-sec-p384"} {
		if _, err := EnrolledEK(nil, kt); !errors.Is(err, ErrNotEK) {
			t.Fatalf("EnrolledEK(%q) = %v, want ErrNotEK", kt, err)
		}
	}
}
