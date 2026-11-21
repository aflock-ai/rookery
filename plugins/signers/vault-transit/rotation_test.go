// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package hashivault

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	vault "github.com/hashicorp/vault/api"
)

// rotatingVault is a Transit fake with real ECDSA keys per version. Sign
// honours key_version (0 or absent: the latest), verify checks the version
// the wire form names, and rotate adds a new latest version, as Vault does.
type rotatingVault struct {
	server *httptest.Server

	mu           sync.Mutex
	keys         map[int64]*ecdsa.PrivateKey
	latest       int64
	replyVersion int64 // when set, sign claims this version in its reply
	signVersions []int64
}

func newRotatingVault(t *testing.T) *rotatingVault {
	t.Helper()
	v := &rotatingVault{keys: map[int64]*ecdsa.PrivateKey{}}
	v.rotate(t)

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/transit/keys/", func(w http.ResponseWriter, _ *http.Request) {
		v.mu.Lock()
		defer v.mu.Unlock()
		keys := map[string]interface{}{}
		for n, k := range v.keys {
			der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			keys[strconv.FormatInt(n, 10)] = map[string]interface{}{
				"public_key": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
			}
		}
		writeData(w, map[string]interface{}{"type": "ecdsa-p256", "latest_version": v.latest, "keys": keys})
	})
	mux.HandleFunc("/v1/transit/sign/", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Input      string      `json:"input"`
			KeyVersion json.Number `json:"key_version"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		v.mu.Lock()
		defer v.mu.Unlock()
		n, _ := req.KeyVersion.Int64()
		if n == 0 {
			n = v.latest
		}
		v.signVersions = append(v.signVersions, n)
		key, ok := v.keys[n]
		if !ok {
			http.Error(w, "no such key version", http.StatusBadRequest)
			return
		}
		digest, _ := base64.StdEncoding.DecodeString(req.Input)
		sig, err := ecdsa.SignASN1(rand.Reader, key, digest)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		claimed := n
		if v.replyVersion != 0 {
			claimed = v.replyVersion
		}
		writeData(w, map[string]interface{}{"signature": fmt.Sprintf("vault:v%d:%s", claimed, base64.StdEncoding.EncodeToString(sig))})
	})
	mux.HandleFunc("/v1/transit/verify/", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Input     string `json:"input"`
			Signature string `json:"signature"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m := signatureWireRegex.FindStringSubmatch(req.Signature)
		if m == nil {
			http.Error(w, "invalid signature encoding", http.StatusBadRequest)
			return
		}
		n, _ := strconv.ParseInt(m[1], 10, 64)
		v.mu.Lock()
		key, ok := v.keys[n]
		v.mu.Unlock()
		if !ok {
			http.Error(w, "no such key version", http.StatusBadRequest)
			return
		}
		digest, _ := base64.StdEncoding.DecodeString(req.Input)
		sig, _ := base64.StdEncoding.DecodeString(m[2])
		writeData(w, map[string]interface{}{"valid": ecdsa.VerifyASN1(&key.PublicKey, digest, sig)})
	})
	v.server = httptest.NewServer(mux)
	t.Cleanup(v.server.Close)
	return v
}

func writeData(w http.ResponseWriter, data map[string]interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": data})
}

// rotate adds a key version and makes it the latest.
func (v *rotatingVault) rotate(t *testing.T) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.latest++
	v.keys[v.latest] = k
}

// newClient is a fresh client with no key version configured, the way the
// Action and cilock build one.
func (v *rotatingVault) newClient(t *testing.T) *client {
	t.Helper()
	cfg := vault.DefaultConfig()
	cfg.Address = v.server.URL
	vc, err := vault.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	vc.SetToken("test-token")
	return &client{client: vc, keyPath: "mykey", transitSecretsEnginePath: "transit"}
}

func sha256Of(s string) []byte {
	d := sha256.Sum256([]byte(s))
	return d[:]
}

// A signature made before a rotation still verifies through Vault after it,
// from a fresh client that never saw the version it was made with.
func TestVerify_AfterRotationFindsTheSigningVersion(t *testing.T) {
	v := newRotatingVault(t)
	sig, err := v.newClient(t).sign(context.Background(), sha256Of("hello"), crypto.SHA256)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	v.rotate(t)

	fresh := v.newClient(t)
	if err := fresh.verify(context.Background(), bytes.NewReader([]byte("hello")), sig, crypto.SHA256); err != nil {
		t.Fatalf("a v1 signature must verify after rotation to v2: %v", err)
	}
	if err := fresh.verify(context.Background(), bytes.NewReader([]byte("tampered")), sig, crypto.SHA256); err == nil {
		t.Fatal("a signature over other data must not verify under any version")
	}
}

// A rotation between reading the public key and signing does not move the
// signature onto another version: the signature verifies under the public
// key the same client published.
func TestSign_UsesTheVersionItsPublicKeyNames(t *testing.T) {
	v := newRotatingVault(t)
	c := v.newClient(t)
	pubPEM, err := c.getPublicKeyBytes(context.Background())
	if err != nil {
		t.Fatalf("public key: %v", err)
	}

	v.rotate(t)

	sig, err := c.sign(context.Background(), sha256Of("hello"), crypto.SHA256)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	block, _ := pem.Decode(pubPEM)
	if block == nil {
		t.Fatalf("public key is not PEM: %q", pubPEM)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), sha256Of("hello"), sig) {
		t.Fatalf("signature does not verify under the published public key (sign used versions %v)", v.signVersions)
	}
}

// A reply naming a version other than the pinned one is refused: its
// signature would not verify under the public key this signer publishes.
func TestSign_RefusesAReplyForAnotherVersion(t *testing.T) {
	v := newRotatingVault(t)
	v.rotate(t)
	c := v.newClient(t)
	if _, err := c.getPublicKeyBytes(context.Background()); err != nil {
		t.Fatal(err)
	}
	v.mu.Lock()
	v.replyVersion = 1
	v.mu.Unlock()

	_, err := c.sign(context.Background(), sha256Of("hello"), crypto.SHA256)
	if err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("expected a version mismatch error, got %v", err)
	}
}
