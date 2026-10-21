package agentdevicekey

import (
	"crypto"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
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
