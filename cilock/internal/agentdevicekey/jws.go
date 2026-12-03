package agentdevicekey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// SignCompactES256 makes the compact JWS (RFC 7515 §7.1) the platform accepts
// as a proof by this key: a protected header of exactly alg ES256 and typ,
// the payload, and the signature as the 64-byte r||s RFC 7518 §3.4 requires,
// not the ASN.1 DER a crypto.Signer returns. The header never names a key;
// the platform verifies against the key it already holds
// (judge-api pkg/agentdevicekey.VerifyCompactES256).
func SignCompactES256(s crypto.Signer, typ string, payload []byte) (string, error) {
	if _, _, err := coordinates(s.Public()); err != nil {
		return "", err
	}
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}{"ES256", typ})
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(input))
	der, err := s.Sign(nil, digest[:], crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("agentdevicekey: sign: %w", err)
	}
	var sig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil || len(rest) != 0 || sig.R == nil || sig.S == nil || sig.R.BitLen() > 256 || sig.S.BitLen() > 256 {
		return "", errors.New("agentdevicekey: the signer answered no P-256 ASN.1 ECDSA signature")
	}
	raw := make([]byte, 64)
	sig.R.FillBytes(raw[:32])
	sig.S.FillBytes(raw[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(raw), nil
}

// SignCompactNode is the compact JWS a node key's proofs carry: ES256 from a
// P-256 key (SignCompactES256, byte for byte) and ES384 from a P-384 key, with
// the 96-byte r||s over SHA-384 RFC 7518 §3.4 requires. The platform's node
// doors take the alg the registered key requires (alps2-contract A16); an
// agent device key stays SignCompactES256.
func SignCompactNode(s crypto.Signer, typ string, payload []byte) (string, error) {
	pub, ok := s.Public().(*ecdsa.PublicKey)
	if !ok {
		return "", errors.New("agentdevicekey: the node key is not ECDSA")
	}
	// The registry names each curve's algorithm and JWS alg, so neither is
	// spelled here (jade check crypto-sites).
	p256, ok256 := cryptoutil.LookupAlgorithm("ecdsa-p256-sha256")
	p384, ok384 := cryptoutil.LookupAlgorithm("ecdsa-p384-sha384")
	switch {
	case ok256 && p256.MatchKey(pub):
		return SignCompactES256(s, typ, payload)
	case ok384 && p384.MatchKey(pub) && p384.JOSE != "":
	default:
		return "", fmt.Errorf("agentdevicekey: a node key on %s signs no proof (want P-256 or P-384)", pub.Curve.Params().Name)
	}
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}{p384.JOSE, typ})
	if err != nil {
		return "", err
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha512.Sum384([]byte(input))
	der, err := s.Sign(nil, digest[:], crypto.SHA384)
	if err != nil {
		return "", fmt.Errorf("agentdevicekey: sign: %w", err)
	}
	var sig struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil || len(rest) != 0 || sig.R == nil || sig.S == nil || sig.R.BitLen() > 384 || sig.S.BitLen() > 384 {
		return "", errors.New("agentdevicekey: the signer answered no P-384 ASN.1 ECDSA signature")
	}
	raw := make([]byte, 96)
	sig.R.FillBytes(raw[:48])
	sig.S.FillBytes(raw[48:])
	return input + "." + base64.RawURLEncoding.EncodeToString(raw), nil
}
