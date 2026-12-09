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

package workspacelink

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func platformKey(t testing.TB) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func jwksOf(kid string, k *mldsa.PrivateKey) []byte {
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{
		{"kty": "AKP", "alg": GrantAlg, "kid": kid, "pub": b64.EncodeToString(k.PublicKey().Bytes())},
	}})
	return b
}

// signToken signs header and claims as given, so a test can forge any shape.
func signToken(t testing.TB, k *mldsa.PrivateKey, hdr, cl map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(hdr)
	c, _ := json.Marshal(cl)
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	sig, err := k.Sign(nil, []byte(in), &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64.EncodeToString(sig)
}

func goodClaims() map[string]any {
	return map[string]any{
		"jti": "g1", "workspace_id": testWorkspace, "node_key_digest": testKey, "agent_key_digest": strings.Repeat("c", 64),
		"sha": strings.Repeat("a", 40), "step": "test", "exp": float64(testNow.Add(5 * time.Minute).Unix()),
		"agent_endpoint": "198.28.156.20:58461",
	}
}

func goodHeader() map[string]any { return map[string]any{"alg": GrantAlg, "kid": "k1"} }

func TestJWSVerifierAcceptsAPlatformGrant(t *testing.T) {
	k := platformKey(t)
	keys, err := ParseJWKS(jwksOf("k1", k))
	if err != nil {
		t.Fatal(err)
	}
	g, err := JWSVerifier{keys}.Verify(context.Background(), signToken(t, k, goodHeader(), goodClaims()))
	if err != nil {
		t.Fatal(err)
	}
	want := Grant{ID: "g1", WorkspaceID: testWorkspace, NodeKeyDigest: testKey, AgentKeyDigest: strings.Repeat("c", 64),
		Sha: strings.Repeat("a", 40), Step: "test", ExpiresAt: testNow.Add(5 * time.Minute), AgentEndpoint: "198.28.156.20:58461"}
	if g != want {
		t.Fatalf("grant %+v, want %+v", g, want)
	}
}

func TestJWSVerifierRefusals(t *testing.T) {
	k := platformKey(t)
	other := platformKey(t)
	keys, _ := ParseJWKS(jwksOf("k1", k))
	good := signToken(t, k, goodHeader(), goodClaims())
	parts := strings.Split(good, ".")
	tamper := func(c map[string]any) string { // claims changed after signing
		b, _ := json.Marshal(c)
		return parts[0] + "." + b64.EncodeToString(b) + "." + parts[2]
	}
	noExp := goodClaims()
	delete(noExp, "exp")
	badExp := goodClaims()
	badExp["exp"] = "tomorrow"
	hdr := func(m map[string]any) map[string]any {
		h := goodHeader()
		for k, v := range m {
			h[k] = v
		}
		return h
	}
	for name, tok := range map[string]string{
		"es384":                   signToken(t, k, hdr(map[string]any{"alg": "ES384"}), goodClaims()),
		"none":                    parts[0][:0] + b64.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + ".",
		"hs256 named":             signToken(t, k, hdr(map[string]any{"alg": "HS256"}), goodClaims()),
		"lowercase alg":           signToken(t, k, hdr(map[string]any{"alg": "ml-dsa-65"}), goodClaims()),
		"ml-dsa-44":               signToken(t, k, hdr(map[string]any{"alg": "ML-DSA-44"}), goodClaims()),
		"unknown kid":             signToken(t, k, hdr(map[string]any{"kid": "k2"}), goodClaims()),
		"no kid":                  signToken(t, k, map[string]any{"alg": GrantAlg}, goodClaims()),
		"signed by another key":   signToken(t, other, goodHeader(), goodClaims()),
		"claims tampered":         tamper(map[string]any{"jti": "g1", "sha": strings.Repeat("b", 40), "exp": 9999999999.0}),
		"crit header":             signToken(t, k, hdr(map[string]any{"crit": []string{"x"}}), goodClaims()),
		"no exp":                  signToken(t, k, goodHeader(), noExp),
		"exp not a date":          signToken(t, k, goodHeader(), badExp),
		"two parts":               parts[0] + "." + parts[1],
		"four parts":              good + ".x",
		"empty":                   "",
		"truncated signature":     good[:len(good)-8],
		"garbage":                 "a.b.c",
		"over the offer size":     strings.Repeat("a", maxOfferBytes+1),
		"trailing data in claims": signTrailing(t, k),
	} {
		if _, err := (JWSVerifier{keys}).Verify(context.Background(), tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func signTrailing(t *testing.T, k *mldsa.PrivateKey) string {
	h, _ := json.Marshal(goodHeader())
	c, _ := json.Marshal(goodClaims())
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(append(c, []byte(` {"x":1}`)...))
	sig, err := k.Sign(nil, []byte(in), &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64.EncodeToString(sig)
}

func TestParseJWKSRefusals(t *testing.T) {
	k := platformKey(t)
	pub := b64.EncodeToString(k.PublicKey().Bytes())
	for name, doc := range map[string]string{
		"empty set":        `{"keys":[]}`,
		"not json":         `nope`,
		"an EC key":        `{"keys":[{"kty":"EC","crv":"P-384","kid":"k1","alg":"ES384","x":"AA","y":"AA"}]}`,
		"wrong alg":        `{"keys":[{"kty":"AKP","alg":"ML-DSA-44","kid":"k1","pub":"` + pub + `"}]}`,
		"no kid":           `{"keys":[{"kty":"AKP","alg":"ML-DSA-65","pub":"` + pub + `"}]}`,
		"short key":        `{"keys":[{"kty":"AKP","alg":"ML-DSA-65","kid":"k1","pub":"AAAA"}]}`,
		"duplicate kid":    `{"keys":[{"kty":"AKP","alg":"ML-DSA-65","kid":"k1","pub":"` + pub + `"},{"kty":"AKP","alg":"ML-DSA-65","kid":"k1","pub":"` + pub + `"}]}`,
		"one good, one EC": `{"keys":[{"kty":"AKP","alg":"ML-DSA-65","kid":"k1","pub":"` + pub + `"},{"kty":"EC","kid":"k2"}]}`,
	} {
		if _, err := ParseJWKS([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// FuzzVerifyToken drives the token parser with the signing key known to the
// verifier, so a mutation that keeps a signature valid is reachable; whatever
// the bytes, Verify must not panic and must not hand back a grant it did not
// verify.
func FuzzVerifyToken(f *testing.F) {
	k := platformKey(f)
	keys, _ := ParseJWKS(jwksOf("k1", k))
	good := signToken(f, k, goodHeader(), goodClaims())
	f.Add(good)
	f.Add("")
	f.Add("a.b.c")
	f.Add(good[:len(good)/2])
	f.Fuzz(func(t *testing.T, tok string) {
		g, err := JWSVerifier{keys}.Verify(context.Background(), tok)
		if err == nil && tok != good {
			t.Fatalf("a token that is not the signed one verified: %q -> %+v", tok, g)
		}
	})
}

func FuzzParseJWKS(f *testing.F) {
	k := platformKey(f)
	f.Add(jwksOf("k1", k))
	f.Add([]byte(`{"keys":[]}`))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseJWKS(b) })
}
