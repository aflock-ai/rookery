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

package workspacelink

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

var b64 = base64.RawURLEncoding.Strict()

// GrantAlg is the only JWS algorithm a grant may carry. Pushgate compute is
// post-quantum only (pushgate-compute.md 4.9): ES384, RS256, EdDSA and "none"
// are refused by name, and so is every other string.
const GrantAlg = "ML-DSA-65"

// KeySet is the platform's grant-signing public keys by kid, from its JWKS.
type KeySet map[string]*mldsa.PublicKey

// ParseJWKS reads a JWKS and keeps its ML-DSA-65 keys (kty "AKP", alg
// "ML-DSA-65", the raw FIPS 204 public key in "pub"). A key of any other kind
// in the set is an error, not skipped: a verifier must not quietly run on a
// platform set it does not understand.
func ParseJWKS(b []byte) (KeySet, error) {
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Alg string `json:"alg"`
			Kid string `json:"kid"`
			Pub string `json:"pub"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("workspacelink: jwks: %w", err)
	}
	set := KeySet{}
	for _, k := range doc.Keys {
		if k.Kty != "AKP" || k.Alg != GrantAlg || k.Kid == "" {
			return nil, fmt.Errorf("workspacelink: jwks: key %q is kty %q alg %q, want AKP %s with a kid", k.Kid, k.Kty, k.Alg, GrantAlg)
		}
		raw, err := b64.DecodeString(k.Pub)
		if err != nil {
			return nil, fmt.Errorf("workspacelink: jwks: key %q: %w", k.Kid, err)
		}
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if err != nil {
			return nil, fmt.Errorf("workspacelink: jwks: key %q: %w", k.Kid, err)
		}
		if _, dup := set[k.Kid]; dup {
			return nil, fmt.Errorf("workspacelink: jwks: kid %q appears twice", k.Kid)
		}
		set[k.Kid] = pk
	}
	if len(set) == 0 {
		return nil, errors.New("workspacelink: jwks: no keys")
	}
	return set, nil
}

// JWSVerifier is the Verifier for the platform's grant: a compact JWS signed
// with ML-DSA-65 by a key in Keys. It checks the signature and the algorithm
// and reads the claims; Node checks expiry and identity (Node.checkGrant).
type JWSVerifier struct{ Keys KeySet }

// claims are the grant's JWT claims. Names the platform's issuer must use.
type claims struct {
	ID             string   `json:"jti"`
	WorkspaceID    string   `json:"workspace_id"`
	NodeKeyDigest  string   `json:"node_key_digest"`
	AgentKeyDigest string   `json:"agent_key_digest"`
	Sha            string   `json:"sha"`
	Step           string   `json:"step"`
	AgentEndpoint  string   `json:"agent_endpoint"`
	Exp            *float64 `json:"exp"`
}

// Verify implements Verifier.
func (v JWSVerifier) Verify(_ context.Context, token string) (Grant, error) {
	if len(token) > maxOfferBytes {
		return Grant{}, errors.New("token too long")
	}
	if err := checkAlphabet(token); err != nil {
		return Grant{}, err
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Grant{}, errors.New("not a compact JWS")
	}
	pk, err := v.signer(parts[0])
	if err != nil {
		return Grant{}, err
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return Grant{}, fmt.Errorf("signature: %w", err)
	}
	if err := mldsa.Verify(pk, []byte(parts[0]+"."+parts[1]), sig, nil); err != nil {
		return Grant{}, errors.New("signature does not verify")
	}
	body, err := b64.DecodeString(parts[1])
	if err != nil {
		return Grant{}, fmt.Errorf("claims: %w", err)
	}
	var c claims
	if err := strictJSON(body, &c); err != nil {
		return Grant{}, fmt.Errorf("claims: %w", err)
	}
	exp, err := numericDate(c.Exp)
	if err != nil {
		return Grant{}, err
	}
	return Grant{
		ID: c.ID, WorkspaceID: c.WorkspaceID, NodeKeyDigest: c.NodeKeyDigest, AgentKeyDigest: c.AgentKeyDigest,
		Sha: c.Sha, Step: c.Step, ExpiresAt: exp, AgentEndpoint: c.AgentEndpoint,
	}, nil
}

// strictJSON decodes one JSON object and nothing after it.
func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// checkAlphabet refuses any byte a compact JWS does not use. The base64
// decoder skips CR and LF, so without this a token could carry them.
func checkAlphabet(token string) error {
	for i := 0; i < len(token); i++ {
		c := token[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return errors.New("token has a byte outside the compact JWS alphabet")
		}
	}
	return nil
}

// signer reads the protected header and returns the key it names, refusing any
// algorithm but GrantAlg and any critical extension.
func (v JWSVerifier) signer(header string) (*mldsa.PublicKey, error) {
	hdrB, err := b64.DecodeString(header)
	if err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	var hdr struct {
		Alg  string   `json:"alg"`
		Kid  string   `json:"kid"`
		Crit []string `json:"crit"`
	}
	if err := strictJSON(hdrB, &hdr); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	if len(hdr.Crit) > 0 {
		return nil, errors.New("header has critical extensions this verifier does not know")
	}
	if hdr.Alg != GrantAlg {
		return nil, fmt.Errorf("alg %q is not %s", hdr.Alg, GrantAlg)
	}
	pk, ok := v.Keys[hdr.Kid]
	if !ok {
		return nil, fmt.Errorf("kid %q is not a platform grant key", hdr.Kid)
	}
	return pk, nil
}

// numericDate converts a JWT NumericDate, refusing a missing, negative,
// non-finite or absurdly distant one.
func numericDate(f *float64) (time.Time, error) {
	if f == nil || math.IsNaN(*f) || math.IsInf(*f, 0) || *f < 0 || *f > 1<<40 {
		return time.Time{}, errors.New("claims: exp is missing or not a date")
	}
	sec, frac := math.Modf(*f)
	return time.Unix(int64(sec), int64(frac*1e9)).UTC(), nil
}
