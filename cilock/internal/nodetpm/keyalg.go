package nodetpm

import (
	"crypto"
	_ "crypto/sha512" // registers crypto.SHA384, a P-384 key's hash
	"errors"
	"fmt"
	"slices"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// The AK and node signing key come in two shapes, named by their
// nodeevidence key.algorithm (alps2-contract A16): ecdsa-p384, P-384 with
// SHA-384 as name algorithm and ECDSA hash, where the TPM lists the curve
// (the 2026-12-02 NSA advisory); and ecdsa-p256, the P-256/SHA-256 template
// keyTemplate has always made. The SRK stays the P-256 ECCSRKTemplate for
// both: a child's private area is protected by the SRK's symmetric
// AES-128-CFB key from its seed, not by its ECC point, and changing it would
// orphan every stored blob (docs/design/planned/node-key-p384.md).
type keyAlg struct {
	curve tpm2.TPMECCCurve
	hash  tpm2.TPMAlgID
	h     crypto.Hash
}

var keyAlgs = map[string]keyAlg{
	nodeevidence.NodeKeyECDSAP384: {tpm2.TPMECCNistP384, tpm2.TPMAlgSHA384, crypto.SHA384},
	nodeevidence.NodeKeyECDSAP256: {tpm2.TPMECCNistP256, tpm2.TPMAlgSHA256, crypto.SHA256},
}

// ErrUnknownKeyAlgorithm: an algorithm, or a public area, that is neither
// node key shape.
var ErrUnknownKeyAlgorithm = errors.New("not a node key algorithm (want ecdsa-p384 or ecdsa-p256)")

// AKTemplateFor is the restricted AK template for alg.
func AKTemplateFor(alg string) (tpm2.TPMTPublic, error) { return templateFor(alg, true) }

// SigningKeyTemplateFor is the unrestricted node signing key template for alg.
func SigningKeyTemplateFor(alg string) (tpm2.TPMTPublic, error) { return templateFor(alg, false) }

func templateFor(alg string, restricted bool) (tpm2.TPMTPublic, error) {
	a, ok := keyAlgs[alg]
	if !ok {
		return tpm2.TPMTPublic{}, fmt.Errorf("key template %q: %w", alg, ErrUnknownKeyAlgorithm)
	}
	return keyTemplateOn(restricted, a.curve, a.hash), nil
}

// KeyAlgorithm names the shape of a node key's public area: its curve, with
// that curve's hash as both name algorithm and ECDSA hash. Anything else is
// ErrUnknownKeyAlgorithm.
func KeyAlgorithm(pub tpm2.TPMTPublic) (string, error) {
	if pub.Type != tpm2.TPMAlgECC {
		return "", ErrUnknownKeyAlgorithm
	}
	ecc, err := pub.Parameters.ECCDetail()
	if err != nil || ecc.Scheme.Scheme != tpm2.TPMAlgECDSA {
		return "", ErrUnknownKeyAlgorithm
	}
	s, err := ecc.Scheme.Details.ECDSA()
	if err != nil {
		return "", ErrUnknownKeyAlgorithm
	}
	for name, a := range keyAlgs {
		if ecc.CurveID == a.curve && pub.NameAlg == a.hash && s.HashAlg == a.hash {
			return name, nil
		}
	}
	return "", ErrUnknownKeyAlgorithm
}

// KeyHashFor is the hash a node key's scheme signs over: SHA-384 for
// ecdsa-p384, SHA-256 for ecdsa-p256.
func KeyHashFor(pub tpm2.TPMTPublic) (crypto.Hash, error) {
	alg, err := KeyAlgorithm(pub)
	if err != nil {
		return 0, err
	}
	return keyAlgs[alg].h, nil
}

// ECCCurves is the TPM's TPM_CAP_ECC_CURVES list (TPM 2.0 Part 3,
// TPM2_GetCapability), every page of it.
func ECCCurves(t transport.TPM) ([]tpm2.TPMECCCurve, error) {
	t = retrying(t)
	var out []tpm2.TPMECCCurve
	next := uint32(0)
	for range 16 {
		rsp, err := tpm2.GetCapability{Capability: tpm2.TPMCapECCCurves, Property: next, PropertyCount: 64}.Execute(t)
		if err != nil {
			return nil, fmt.Errorf("get capability ecc curves: %w", err)
		}
		l, err := rsp.CapabilityData.Data.ECCCurves()
		if err != nil {
			return nil, fmt.Errorf("get capability ecc curves: %w", err)
		}
		out = append(out, l.ECCCurves...)
		if !rsp.MoreData || len(l.ECCCurves) == 0 {
			return out, nil
		}
		next = uint32(l.ECCCurves[len(l.ECCCurves)-1]) + 1
	}
	return nil, errors.New("get capability ecc curves: the TPM never stopped answering more data")
}

// PreferredKeyAlgorithm is the node key algorithm to make on this TPM:
// ecdsa-p384 when it lists TPM_ECC_NIST_P384, else ecdsa-p256 (the TPM 2.0 PC
// Client profile mandates only P-256).
func PreferredKeyAlgorithm(t transport.TPM) (string, error) {
	curves, err := ECCCurves(t)
	if err != nil {
		return "", err
	}
	return preferredFrom(curves), nil
}

func preferredFrom(curves []tpm2.TPMECCCurve) string {
	if containsCurve(curves, tpm2.TPMECCNistP384) {
		return nodeevidence.NodeKeyECDSAP384
	}
	return nodeevidence.NodeKeyECDSAP256
}

func containsCurve(curves []tpm2.TPMECCCurve, c tpm2.TPMECCCurve) bool {
	return slices.Contains(curves, c)
}
