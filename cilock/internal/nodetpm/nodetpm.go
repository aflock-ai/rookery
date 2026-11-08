// Package nodetpm is the TPM half of ALPS 2 node attestation (plan
// alps2-linux-v5.md §4.1): EK, attestation key (AK), node signing key, and
// ActivateCredential, Certify and Sign. Functions take a transport.TPM so the
// same code runs on /dev/tpmrm0 and on swtpm.
package nodetpm

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// Object is a key loaded in the TPM.
type Object struct {
	Handle tpm2.TPMHandle
	Name   tpm2.TPM2BName
	Public tpm2.TPMTPublic
}

// Blob is a TPM-wrapped child key. Anyone holding it who can open the same TPM
// can load it, so callers store it 0600 under a 0700 directory.
type Blob struct {
	Public  []byte // marshalled TPM2B_PUBLIC contents (TPMT_PUBLIC)
	Private []byte // marshalled TPM2B_PRIVATE contents
}

// keyTemplate: ECDSA P-256/SHA-256, fixedTPM|fixedParent|sensitiveDataOrigin,
// so the private part never existed outside this TPM (§4.1 requires all three).
//
// noDA: the key's authValue is empty, so dictionary-attack protection guards no
// secret. What it did do is count every unclean shutdown as a failed
// authorization (TPM 2.0 Part 1, "Dictionary Attack Protection"), and after a
// few reboots a TPM in lockout refused a long-lived agent's key until a person
// cleared it (#18055, A12). The SRK under it is already noDA (go-tpm's
// ECCSRKTemplate, the TCG template).
func keyTemplate(restricted bool) tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true,
			FixedParent:         true,
			SensitiveDataOrigin: true,
			UserWithAuth:        true,
			NoDA:                true,
			Restricted:          restricted,
			SignEncrypt:         true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Scheme: tpm2.TPMTECCScheme{
				Scheme: tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA,
					&tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
			CurveID: tpm2.TPMECCNistP256,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{}),
	}
}

// AKTemplate is restricted: it signs only TPM-produced data such as TPMS_ATTEST.
func AKTemplate() tpm2.TPMTPublic { return keyTemplate(true) }

// SigningKeyTemplate is unrestricted: DSSE signs digests of caller-chosen bytes.
func SigningKeyTemplate() tpm2.TPMTPublic { return keyTemplate(false) }

func createPrimary(t transport.TPM, hierarchy tpm2.TPMHandle, tmpl tpm2.TPMTPublic) (*Object, error) {
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{Handle: hierarchy, Auth: tpm2.PasswordAuth(nil)},
		InPublic:      tpm2.New2B(tmpl),
	}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("create primary: %w", err)
	}
	o := &Object{Handle: rsp.ObjectHandle, Name: rsp.Name}
	pub, err := rsp.OutPublic.Contents()
	if err != nil {
		Flush(t, o)
		return nil, fmt.Errorf("decode primary public area: %w", err)
	}
	o.Public = *pub
	return o, nil
}

// CreateEK recreates the RSA-2048 EK from the TCG default template (L-1). It is
// derived from the endorsement seed; on NitroTPM it equals GetInstanceTpmEkPub (T2).
func CreateEK(t transport.TPM) (*Object, error) {
	t = retrying(t)
	return createPrimary(t, tpm2.TPMRHEndorsement, tpm2.RSAEKTemplate)
}

// CreateSRK creates the ECC P-256 storage root key, the parent of AK and key.
func CreateSRK(t transport.TPM) (*Object, error) {
	t = retrying(t)
	return createPrimary(t, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
}

// CreateKey creates a child of srk from tmpl and returns its wrapped blob.
func CreateKey(t transport.TPM, srk *Object, tmpl tpm2.TPMTPublic) (*Blob, error) {
	t = retrying(t)
	rsp, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: srk.Handle, Name: srk.Name, Auth: tpm2.PasswordAuth(nil)},
		InPublic:     tpm2.New2B(tmpl),
	}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("create key: %w", err)
	}
	return &Blob{Public: rsp.OutPublic.Bytes(), Private: tpm2.Marshal(rsp.OutPrivate)}, nil
}

// Load loads a blob under srk.
func Load(t transport.TPM, srk *Object, b *Blob) (*Object, error) {
	t = retrying(t)
	priv, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](b.Private)
	if err != nil {
		return nil, fmt.Errorf("decode private blob: %w", err)
	}
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](b.Public)
	if err != nil {
		return nil, fmt.Errorf("decode public blob: %w", err)
	}
	rsp, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{Handle: srk.Handle, Name: srk.Name, Auth: tpm2.PasswordAuth(nil)},
		InPrivate:    *priv,
		InPublic:     tpm2.BytesAs2B[tpm2.TPMTPublic](b.Public),
	}.Execute(t)
	if err != nil {
		return nil, fmt.Errorf("load key: %w", err)
	}
	return &Object{Handle: rsp.ObjectHandle, Name: rsp.Name, Public: *pub}, nil
}

// Flush unloads o; an already-gone handle is not the caller's failure.
func Flush(t transport.TPM, o *Object) {
	t = retrying(t)
	if o != nil {
		_, _ = tpm2.FlushContext{FlushHandle: o.Handle}.Execute(t)
	}
}

// ActivateCredential recovers the server's MakeCredential secret. The TPM
// releases it only if ek decrypts the seed and the blob names ak.
func ActivateCredential(t transport.TPM, ak, ek *Object, credentialBlob, encryptedSecret []byte) ([]byte, error) {
	t = retrying(t)
	rsp, err := tpm2.ActivateCredential{
		ActivateHandle: tpm2.AuthHandle{Handle: ak.Handle, Name: ak.Name, Auth: tpm2.PasswordAuth(nil)},
		KeyHandle: tpm2.AuthHandle{Handle: ek.Handle, Name: ek.Name,
			Auth: tpm2.Policy(tpm2.TPMAlgSHA256, 16, endorsementPolicy)},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: credentialBlob},
		Secret:         tpm2.TPM2BEncryptedSecret{Buffer: encryptedSecret},
	}.Execute(t)
	if err != nil {
		return nil, authFailure("activate credential", err)
	}
	return rsp.CertInfo.Buffer, nil
}

// endorsementPolicy satisfies the TCG EK's authPolicy, PolicySecret(TPM_RH_ENDORSEMENT).
func endorsementPolicy(t transport.TPM, session tpm2.TPMISHPolicy, nonceTPM tpm2.TPM2BNonce) error {
	_, err := tpm2.PolicySecret{
		AuthHandle:    tpm2.AuthHandle{Handle: tpm2.TPMRHEndorsement, Auth: tpm2.PasswordAuth(nil)},
		PolicySession: session,
		NonceTPM:      nonceTPM,
	}.Execute(t)
	return err
}

// Certify returns the marshalled TPMS_ATTEST (key loaded here, extraData =
// nonce) and the marshalled TPMT_SIGNATURE by ak over it.
func Certify(t transport.TPM, key, ak *Object, nonce []byte) (attest, sig []byte, err error) {
	t = retrying(t)
	rsp, err := tpm2.Certify{
		ObjectHandle:   tpm2.AuthHandle{Handle: key.Handle, Name: key.Name, Auth: tpm2.PasswordAuth(nil)},
		SignHandle:     tpm2.AuthHandle{Handle: ak.Handle, Name: ak.Name, Auth: tpm2.PasswordAuth(nil)},
		QualifyingData: tpm2.TPM2BData{Buffer: nonce},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
	}.Execute(t)
	if err != nil {
		return nil, nil, authFailure("certify", err)
	}
	return rsp.CertifyInfo.Bytes(), tpm2.Marshal(rsp.Signature), nil
}

// Sign signs a SHA-256 digest with an unrestricted ECDSA key and returns an
// ASN.1 DER signature, the encoding crypto/ecdsa.VerifyASN1 and DSSE use.
func Sign(t transport.TPM, key *Object, digest []byte) ([]byte, error) {
	t = retrying(t)
	if len(digest) != sha256.Size {
		return nil, fmt.Errorf("sign: digest is %d bytes, want %d", len(digest), sha256.Size)
	}
	rsp, err := tpm2.Sign{
		KeyHandle:  tpm2.AuthHandle{Handle: key.Handle, Name: key.Name, Auth: tpm2.PasswordAuth(nil)},
		Digest:     tpm2.TPM2BDigest{Buffer: digest},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}.Execute(t)
	if err != nil {
		return nil, authFailure("sign", err)
	}
	return ECDSASignatureDER(rsp.Signature)
}

// authFailure names op's failure and, for TPM_RC_LOCKOUT, says what happened
// and what a person can do, keeping the TPM code for errors.Is. Only a key made
// before keyTemplate set noDA can get here, so the remedy says so.
func authFailure(op string, err error) error {
	if !errors.Is(err, tpm2.TPMRCLockout) {
		return fmt.Errorf("%s: %w", op, err)
	}
	return fmt.Errorf("%s: the TPM is in dictionary-attack lockout and refuses this key. Every unclean shutdown "+
		"of this machine counts as a failed authorization, and enough of them lock the TPM out. This key was made "+
		"by a cilock older than the one that makes keys exempt from lockout (noDA); enroll again to get such a "+
		"key. To use this key now, clear the lockout with `tpm2_dictionarylockout --clear-lockout` (it needs the "+
		"TPM's lockout authorization) or wait out the TPM's lockout recovery time: %w", op, err)
}

// ECDSASignatureDER converts a TPMT_SIGNATURE carrying ECDSA into ASN.1 DER.
func ECDSASignatureDER(sig tpm2.TPMTSignature) ([]byte, error) {
	if sig.SigAlg != tpm2.TPMAlgECDSA {
		return nil, fmt.Errorf("signature algorithm %v is not ECDSA", sig.SigAlg)
	}
	ecc, err := sig.Signature.ECDSA()
	if err != nil {
		return nil, err
	}
	var b cryptobyte.Builder
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(new(big.Int).SetBytes(ecc.SignatureR.Buffer))
		b.AddASN1BigInt(new(big.Int).SetBytes(ecc.SignatureS.Buffer))
	})
	return b.Bytes()
}

// SPKISHA256 is the hex SHA-256 of pub's DER SubjectPublicKeyInfo; for the EK,
// what `aws ec2 get-instance-tpm-ek-pub --key-format der` hashes to.
func SPKISHA256(pub tpm2.TPMTPublic) (string, error) {
	k, err := tpm2.Pub(pub)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}
