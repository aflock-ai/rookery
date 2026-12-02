// jade:ring local

package nodetpm

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/google/go-tpm/tpm2"
)

// The TCG EK Credential Profile 2.6 templates, written out here from the
// spec independently of the production ones, so a wrong production template
// cannot move both sides of a test together. L-1 is go-tpm's RSAEKTemplate,
// the template CreateEK always used (the RSA control).
var (
	// policyASHA256 is TPM2_PolicySecret(TPM_RH_ENDORSEMENT) under SHA-256.
	policyASHA256 = []byte{
		0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8, 0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
		0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64, 0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA,
	}
	// policyBSHA384 is the high-range PolicyB digest under SHA-384.
	policyBSHA384 = []byte{
		0xB2, 0x6E, 0x7D, 0x28, 0xD1, 0x1A, 0x50, 0xBC, 0x53, 0xD8, 0x82, 0xBC,
		0xF5, 0xFD, 0x3A, 0x1A, 0x07, 0x41, 0x48, 0xBB, 0x35, 0xD3, 0xB4, 0xE4,
		0xCB, 0x1C, 0x0A, 0xD9, 0xBD, 0xE4, 0x19, 0xCA, 0xCB, 0x47, 0xBA, 0x09,
		0x69, 0x96, 0x46, 0x15, 0x0F, 0x9F, 0xC0, 0x00, 0xF3, 0xF8, 0x0E, 0x12,
	}
)

func specECCEK(nameAlg tpm2.TPMAlgID, userWithAuth bool, policy []byte, aesBits uint16, curve tpm2.TPMECCCurve, unique int) tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: nameAlg,
		ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
			UserWithAuth: userWithAuth, AdminWithPolicy: true, Restricted: true, Decrypt: true},
		AuthPolicy: tpm2.TPM2BDigest{Buffer: policy},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Symmetric: tpm2.TPMTSymDefObject{
				Algorithm: tpm2.TPMAlgAES,
				KeyBits:   tpm2.NewTPMUSymKeyBits(tpm2.TPMAlgAES, tpm2.TPMKeyBits(aesBits)),
				Mode:      tpm2.NewTPMUSymMode(tpm2.TPMAlgAES, tpm2.TPMAlgCFB),
			},
			Scheme:  tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgNull},
			CurveID: curve,
			KDF:     tpm2.TPMTKDFScheme{Scheme: tpm2.TPMAlgNull},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: make([]byte, unique)},
			Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, unique)},
		}),
	}
}

// specEKTemplates: B.3.3 L-1, B.3.4 L-2 (32-byte zero unique), B.4.4.3 H-3
// (empty unique, userWithAuth set).
var specEKTemplates = map[string]tpm2.TPMTPublic{
	nodeevidence.EKKeyRSA2048:     tpm2.RSAEKTemplate,
	nodeevidence.EKKeyECCNistP256: specECCEK(tpm2.TPMAlgSHA256, false, policyASHA256, 128, tpm2.TPMECCNistP256, 32),
	nodeevidence.EKKeyECCNistP384: specECCEK(tpm2.TPMAlgSHA384, true, policyBSHA384, 256, tpm2.TPMECCNistP384, 0),
}

// An EK is a primary key derived from the endorsement seed and its template,
// so CreateEK made the spec template exactly when the TPM gives the key from
// the spec template the same Name.
func TestCreateEKIsTheTCGTemplateForEachKeyType(t *testing.T) {
	for kind, spec := range specEKTemplates {
		t.Run(kind, func(t *testing.T) {
			tpm := openTestTPM(t)
			ek := must(CreateEK(tpm, kind))(t)
			defer Flush(tpm, ek)
			want := must(createPrimary(tpm, tpm2.TPMRHEndorsement, spec))(t)
			defer Flush(tpm, want)
			if !bytes.Equal(ek.Name.Buffer, want.Name.Buffer) {
				t.Fatalf("CreateEK(%s) Name %x, the spec template's %x", kind, ek.Name.Buffer, want.Name.Buffer)
			}
		})
	}
}

func TestCreateEKRefusesAnUnknownKeyType(t *testing.T) {
	// A nil transport: the refusal comes before the TPM is asked.
	for _, kind := range []string{"", "rsa", "rsa-3072", "ecc-nist-p521", "ecc-nist-p224", "ECC-NIST-P384", "ecc-sm2-p256"} {
		if _, err := CreateEK(nil, kind); !errors.Is(err, ErrNotEK) {
			t.Errorf("CreateEK(%q): %v, want ErrNotEK", kind, err)
		}
	}
}

// Every EK key type releases the server's secret to the AK it was bound to,
// and to nothing else: not another object's Name, not a credential sealed to
// another key of the same curve, not one sealed to an EK of another curve.
func TestActivateCredentialEveryEKKeyType(t *testing.T) {
	for kind := range specEKTemplates {
		t.Run(kind, func(t *testing.T) {
			tpm := openTestTPM(t)
			srk := must(CreateSRK(tpm))(t)
			ak := must(Load(tpm, srk, must(CreateKey(tpm, srk, AKTemplate()))(t)))(t)
			key := must(Load(tpm, srk, must(CreateKey(tpm, srk, SigningKeyTemplate()))(t)))(t)
			Flush(tpm, srk)
			ek := must(CreateEK(tpm, kind))(t)
			secret := make([]byte, 32)
			_, _ = rand.Read(secret)

			blob, seed := makeCredential(t, ek.Public, ak.Name, secret)
			if got := must(ActivateCredential(tpm, ak, ek, blob, seed))(t); !bytes.Equal(got, secret) {
				t.Fatalf("activated %x, want %x", got, secret)
			}
			blob, seed = makeCredential(t, ek.Public, key.Name, secret)
			if _, err := ActivateCredential(tpm, ak, ek, blob, seed); !errors.Is(err, tpm2.TPMRCIntegrity) {
				t.Fatalf("credential for another Name: %v, want TPM_RC_INTEGRITY", err)
			}
			if kind != nodeevidence.EKKeyRSA2048 {
				// The same template and curve with another public point.
				other := ek.Public
				curve := elliptic.P256()
				if kind == nodeevidence.EKKeyECCNistP384 {
					curve = elliptic.P384()
				}
				sk := must(ecdsa.GenerateKey(curve, rand.Reader))(t)
				size := (curve.Params().BitSize + 7) / 8
				other.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
					X: tpm2.TPM2BECCParameter{Buffer: sk.X.FillBytes(make([]byte, size))},
					Y: tpm2.TPM2BECCParameter{Buffer: sk.Y.FillBytes(make([]byte, size))},
				})
				blob, seed = makeCredential(t, other, ak.Name, secret)
				if _, err := ActivateCredential(tpm, ak, ek, blob, seed); err == nil {
					t.Fatal("credential sealed to another key on the EK's curve activated")
				}
			}
			// Sealed to an EK of every other key type, in this same TPM.
			Flush(tpm, key)
			for otherKind := range specEKTemplates {
				if otherKind == kind {
					continue
				}
				o := must(CreateEK(tpm, otherKind))(t)
				Flush(tpm, o)
				blob, seed = makeCredential(t, o.Public, ak.Name, secret)
				if _, err := ActivateCredential(tpm, ak, ek, blob, seed); err == nil {
					t.Fatalf("credential sealed to the %s EK activated with the %s EK", otherKind, kind)
				}
			}
		})
	}
}

// An object in no TCG EK template shape is refused before the TPM is asked,
// so no auth is ever guessed for it.
func TestActivateCredentialRefusesAnEKOfNoTemplate(t *testing.T) {
	ek := &Object{Public: tpm2.TPMTPublic{}}
	for name, p := range map[string]tpm2.TPMTPublic{
		"srk":                   tpm2.ECCSRKTemplate,
		"rsa srk":               tpm2.RSASRKTemplate,
		"empty":                 {},
		"h-3 under sha256":      specECCEK(tpm2.TPMAlgSHA256, true, policyBSHA384, 256, tpm2.TPMECCNistP384, 0),
		"l-2 with userWithAuth": specECCEK(tpm2.TPMAlgSHA256, true, policyASHA256, 128, tpm2.TPMECCNistP256, 32),
		"l-2 with aes-256":      specECCEK(tpm2.TPMAlgSHA256, false, policyASHA256, 256, tpm2.TPMECCNistP256, 32),
		"l-2 on p-384":          specECCEK(tpm2.TPMAlgSHA256, false, policyASHA256, 128, tpm2.TPMECCNistP384, 32),
		"h-3 on p-256":          specECCEK(tpm2.TPMAlgSHA384, true, policyBSHA384, 256, tpm2.TPMECCNistP256, 0),
		"ecc type, rsa unions":  func() tpm2.TPMTPublic { p := tpm2.RSAEKTemplate; p.Type = tpm2.TPMAlgECC; return p }(),
		"h-3 with an rsa unique": func() tpm2.TPMTPublic {
			p := specEKTemplates[nodeevidence.EKKeyECCNistP384]
			p.Unique = tpm2.RSAEKTemplate.Unique
			return p
		}(),
	} {
		ek.Public = p
		if _, err := ActivateCredential(nil, &Object{}, ek, nil, nil); err == nil || !errors.Is(err, ErrNotEK) {
			t.Errorf("%s: %v, want ErrNotEK", name, err)
		}
	}
}
