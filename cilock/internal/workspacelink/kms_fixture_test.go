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
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The kms-grant fixture is a grant from the deployed compute-grant key
// (alias/judge-compute-grant, deploy/cdk/compute_grant_key.go), not a local
// key, so the node's verifier is shown to accept what AWS KMS's ML_DSA_SHAKE_256
// RAW signing produces (#25740, c5b.md "Grants").
//
// public-key.b64 is the key's SPKI DER, base64, as `aws kms get-public-key
// --key-id alias/judge-compute-grant --query PublicKey --output text` prints it.
// jwks.json is that key as computegrant.Issuer.JWKS publishes it. signing-input
// is the JWS signing input computegrant.Issuer.Issue builds, for an obviously
// fake workspace, expired since 2025-12-14 so no node takes it. signature.b64
// is KMS's signature over signing-input, recorded by a person who may call
// kms:Sign on that key (the agent role cannot), from the repo root:
//
//	aws kms sign --profile testifysec-prod --region us-east-1 \
//	  --key-id alias/judge-compute-grant --message-type RAW \
//	  --signing-algorithm ML_DSA_SHAKE_256 \
//	  --message fileb://subtrees/rookery/cilock/internal/workspacelink/testdata/kms-grant/signing-input \
//	  --query Signature --output text \
//	  > subtrees/rookery/cilock/internal/workspacelink/testdata/kms-grant/signature.b64
const kmsFixtureDir = "testdata/kms-grant"

func readKMSFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(kmsFixtureDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// kmsFixtureKey is the raw ML-DSA-65 public key from KMS's SPKI.
func kmsFixtureKey(t *testing.T) *mldsa.PublicKey {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(readKMSFixture(t, "public-key.b64"))))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatalf("KMS public key: %v", err)
	}
	pk, ok := pub.(*mldsa.PublicKey)
	if !ok || pk.Parameters() != mldsa.MLDSA65() {
		t.Fatalf("KMS public key is %T, want ML-DSA-65", pub)
	}
	return pk
}

// The JWKS carries exactly the KMS key, under the kid computegrant.KMSSigner
// derives (first 16 bytes of SHA-256 of the raw key, hex), and the signing
// input names that kid. This half needs no signature.
func TestKMSGrantFixtureKeyIsTheKMSKey(t *testing.T) {
	pk := kmsFixtureKey(t)
	keys, err := ParseJWKS(readKMSFixture(t, "jwks.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pk.Bytes())
	kid := hex.EncodeToString(sum[:16])
	if len(keys) != 1 || keys[kid] == nil {
		t.Fatalf("jwks kids %v, want exactly %s", keys, kid)
	}
	if !bytes.Equal(keys[kid].Bytes(), pk.Bytes()) {
		t.Fatal("jwks key is not the KMS key")
	}
	in := string(readKMSFixture(t, "signing-input"))
	if err := checkAlphabet(in); err != nil || strings.Count(in, ".") != 1 {
		t.Fatalf("signing-input is not header.claims (%v); a trailing newline would be signed too", err)
	}
	hdr, err := b64.DecodeString(strings.SplitN(in, ".", 2)[0])
	if err != nil {
		t.Fatal(err)
	}
	var h struct{ Alg, Kid string }
	if err := json.Unmarshal(hdr, &h); err != nil || h.Alg != GrantAlg || h.Kid != kid {
		t.Fatalf("header %s, want alg %s kid %s", hdr, GrantAlg, kid)
	}
}

// A signature from the real KMS key verifies under the node's JWSVerifier, so
// KMS's ML_DSA_SHAKE_256 RAW is pure ML-DSA-65 with an empty context, and the
// claims read back. Any single flipped bit in the signature or claims refuses.
func TestKMSGrantFixtureVerifiesInTheNode(t *testing.T) {
	sigText, err := os.ReadFile(filepath.Join(kmsFixtureDir, "signature.b64"))
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("testdata/kms-grant/signature.b64 is not recorded yet; the aws kms sign command is in this file's header (#25740)") // jade:allow waits on a kms:Sign only a person can make
	}
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigText)))
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != mldsa.MLDSA65().SignatureSize() {
		t.Fatalf("signature is %d bytes, want %d", len(sig), mldsa.MLDSA65().SignatureSize())
	}
	keys, err := ParseJWKS(readKMSFixture(t, "jwks.json"))
	if err != nil {
		t.Fatal(err)
	}
	in := string(readKMSFixture(t, "signing-input"))
	token := in + "." + b64.EncodeToString(sig)

	g, err := JWSVerifier{Keys: keys}.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("a KMS-signed grant does not verify in the node: %v", err)
	}
	want := Grant{
		ID: "ff6f6f4f1488ec163edd8fd74e0ef106", WorkspaceID: "kms-fixture-25740",
		NodeKeyDigest:  "888435a10d33e147149d63d438afae139bfddc5b04176f9ba7cb456dfd51d4e1",
		AgentKeyDigest: "edec0653cb188950affef0a778541065497c759d4c57e665068dde833186f264",
		Sha:            "ebb08c5283760a54853e1cb9dec21fda24f86ae3", Step: "kms-fixture",
		ExpiresAt: time.Unix(1765670700, 0).UTC(), AgentEndpoint: "192.0.2.1:4433",
	}
	if g != want {
		t.Fatalf("claims %+v, want %+v", g, want)
	}

	// Every bit of the signature, and a bit in each claims byte, is load-bearing.
	for i := range sig {
		bad := bytes.Clone(sig)
		bad[i] ^= 1 << (i % 8)
		if _, err := (JWSVerifier{Keys: keys}).Verify(context.Background(), in+"."+b64.EncodeToString(bad)); err == nil {
			t.Fatalf("signature with byte %d flipped verifies", i)
		}
	}
	dot := strings.IndexByte(in, '.')
	claims, err := b64.DecodeString(in[dot+1:])
	if err != nil {
		t.Fatal(err)
	}
	for i := range claims {
		bad := bytes.Clone(claims)
		bad[i] ^= 0x01
		forged := in[:dot] + "." + b64.EncodeToString(bad) + "." + b64.EncodeToString(sig)
		if _, err := (JWSVerifier{Keys: keys}).Verify(context.Background(), forged); err == nil {
			t.Fatalf("claims with byte %d flipped verify", i)
		}
	}
}
