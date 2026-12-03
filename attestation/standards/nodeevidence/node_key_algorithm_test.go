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

package nodeevidence

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
)

// withNodeKey re-keys the valid base to k: the registration names k under
// algorithm alg (and the AK as akAlg), and the receipt is re-signed by k over
// hash and names k as its node-key subject.
func withNodeKey(t *testing.T, k *ecdsa.PrivateKey, alg, akAlg string, hash crypto.Hash) (Inputs, Policy) {
	t.Helper()
	in, p := valid(t)
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := SPKIDigest(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	reg := &in.Registration.Predicate
	reg.Key.Algorithm, reg.Key.SPKIDERB64, reg.Key.SPKISHA256 = alg, base64.StdEncoding.EncodeToString(der), digest
	reg.AK.Algorithm = akAlg
	in.Registration.Subjects[SubjectNodeKey] = digest

	st, lb := openStatement(t, in)
	for i := range st.Subject {
		if st.Subject[i].Name == SubjectNodeKey {
			st.Subject[i].Digest = map[string]string{"sha256": digest}
		}
	}
	st.Predicate = mustJSON(t, lb)
	env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader(mustJSON(t, st)),
		dsse.SignWithSigners(cryptoutil.NewECDSASigner(k, hash)))
	if err != nil {
		t.Fatal(err)
	}
	in.Receipt.Envelope = env
	return in, p
}

func p384Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func failedChecks(r Result) []Check {
	out := make([]Check, 0, len(r.Failed))
	for _, f := range r.Failed {
		out = append(out, f.Check)
	}
	return out
}

// A P-384 TPM node key, declared ecdsa-p384 and signing over SHA-384, is
// credited; so is the P-256 base, unchanged.
func TestNodeKeyP384IsCredited(t *testing.T) {
	if r := func() Result { in, p := valid(t); return Verify(in, p) }(); !r.Credited {
		t.Fatalf("the P-256 base: %+v", r.Failed)
	}
	in, p := withNodeKey(t, p384Key(t), NodeKeyECDSAP384, NodeKeyECDSAP384, crypto.SHA384)
	if r := Verify(in, p); !r.Credited {
		t.Fatalf("a P-384 node key: %+v", r.Failed)
	}
}

// Every disagreement among the declared algorithm, the DER key's curve and
// the hash the receipt was signed over is refused.
func TestNodeKeyAlgorithmMustMatchTheKeyAndTheHash(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		k    *ecdsa.PrivateKey
		alg  string
		hash crypto.Hash
		want Check
	}{
		{"P-384 key declared ecdsa-p256", p384Key(t), NodeKeyECDSAP256, crypto.SHA384, CheckRegistration},
		{"P-256 key declared ecdsa-p384", p256, NodeKeyECDSAP384, crypto.SHA256, CheckRegistration},
		{"P-384 key signing over SHA-256", p384Key(t), NodeKeyECDSAP384, crypto.SHA256, CheckReceiptSignature},
		{"P-256 key signing over SHA-384", p256, NodeKeyECDSAP256, crypto.SHA384, CheckReceiptSignature},
		{"P-521 key declared ecdsa-p384", p521, NodeKeyECDSAP384, crypto.SHA512, CheckRegistration},
		{"P-384 key declared ecdsa-p521", p384Key(t), "ecdsa-p521", crypto.SHA384, CheckRegistration},
	} {
		t.Run(c.name, func(t *testing.T) {
			in, p := withNodeKey(t, c.k, c.alg, c.alg, c.hash)
			r := Verify(in, p)
			got := failedChecks(r)
			if r.Credited || !containsCheck(got, c.want) {
				t.Fatalf("failed %v, want %s among them: %+v", got, c.want, r.Failed)
			}
		})
	}
}

func containsCheck(cs []Check, c Check) bool {
	for _, x := range cs {
		if x == c {
			return true
		}
	}
	return false
}

// AcceptedNodeKeyAlgorithms: nil requires nothing; a list requires the node
// key's algorithm and, on a TPM registration, the AK's; an unrecorded AK
// algorithm never matches; an empty list accepts none.
func TestNodeKeyAlgorithmPolicy(t *testing.T) {
	p384Only := []string{NodeKeyECDSAP384}
	for _, c := range []struct {
		name     string
		alg, ak  string
		accepted []string
		credited bool
		reason   string
	}{
		{"p384 nil", NodeKeyECDSAP384, NodeKeyECDSAP384, nil, true, ""},
		{"p384 required, p384 key and ak", NodeKeyECDSAP384, NodeKeyECDSAP384, p384Only, true, ""},
		{"p384 required, ak p256", NodeKeyECDSAP384, NodeKeyECDSAP256, p384Only, false, `AK algorithm "ecdsa-p256" is not accepted`},
		{"p384 required, ak unrecorded", NodeKeyECDSAP384, "", p384Only, false, "records no AK algorithm"},
		{"empty list", NodeKeyECDSAP384, NodeKeyECDSAP384, []string{}, false, "is not accepted"},
	} {
		t.Run(c.name, func(t *testing.T) {
			in, p := withNodeKey(t, p384Key(t), c.alg, c.ak, crypto.SHA384)
			p.AcceptedNodeKeyAlgorithms = c.accepted
			r := Verify(in, p)
			if r.Credited != c.credited || (c.reason != "" && !refusedNaming(r, c.reason)) {
				t.Fatalf("credited=%v, want %v naming %q: %+v", r.Credited, c.credited, c.reason, r.Failed)
			}
		})
	}
	// The P-256 base, nil and p384-only.
	in, p := valid(t)
	if r := Verify(in, p); !r.Credited {
		t.Fatalf("p256 under nil: %+v", r.Failed)
	}
	p.AcceptedNodeKeyAlgorithms = p384Only
	if r := Verify(in, p); r.Credited || !refusedNaming(r, `node key algorithm "ecdsa-p256" is not accepted`) {
		t.Fatalf("p256 under p384-only: %+v", r)
	}

	// A Mac: the Secure Enclave key is ecdsa-p256, credited under nil and
	// refused under a P-384-only policy; a Mac claiming ecdsa-p384 is refused
	// under every policy, since no Secure Enclave key is P-384.
	in, p = appleShaped(t)
	if r := Verify(in, p); !r.Credited {
		t.Fatalf("a Mac under nil: %+v", r.Failed)
	}
	p.AcceptedNodeKeyAlgorithms = p384Only
	if r := Verify(in, p); r.Credited || !refusedNaming(r, `node key algorithm "ecdsa-p256" is not accepted`) {
		t.Fatalf("a Mac under p384-only: %+v", r)
	}
	in, p = appleShaped(t)
	in.Registration.Predicate.Key.Algorithm = NodeKeyECDSAP384
	if r := Verify(in, p); r.Credited || !refusedNaming(r, "want ecdsa-p256") {
		t.Fatalf("a Mac claiming ecdsa-p384: %+v", r)
	}
}

// An AK algorithm outside the two the platform mints is refused under any
// policy, as an EK key type outside the templates is.
func TestAKAlgorithmOutsideTheSetIsRefused(t *testing.T) {
	for _, ak := range []string{"ecdsa-p521", "rsa-2048", "ed25519", "ECDSA-P384", "ecdsa-p384 "} {
		in, p := withNodeKey(t, p384Key(t), NodeKeyECDSAP384, ak, crypto.SHA384)
		if r := Verify(in, p); r.Credited || !refusedNaming(r, "is not an AK algorithm") {
			t.Fatalf("ak %q: %+v", ak, r)
		}
	}
}

// The schema admits both key algorithms and the optional AK member.
func TestNodeKeyAlgorithmSchema(t *testing.T) {
	reg := compile(t, RegistrationSchema())
	for _, tc := range []struct {
		alg, ak any
		ok      bool
	}{
		{NodeKeyECDSAP256, nil, true}, {NodeKeyECDSAP384, nil, true}, {NodeKeyECDSAP384, NodeKeyECDSAP384, true},
		{NodeKeyECDSAP256, NodeKeyECDSAP256, true}, {"ecdsa-p521", nil, false}, {NodeKeyECDSAP384, "ecdsa-p521", false},
		{NodeKeyECDSAP384, "", false},
	} {
		m := asMap(t, exampleRegistration())
		m["key"].(map[string]any)["algorithm"] = tc.alg
		if ak, ok := m["ak"].(map[string]any); ok {
			delete(ak, "algorithm")
			if tc.ak != nil {
				ak["algorithm"] = tc.ak
			}
		} else {
			t.Fatal("the example registration has no ak")
		}
		if err := reg.Validate(m); (err == nil) != tc.ok {
			t.Fatalf("key %v ak %v: err=%v, want ok=%v", tc.alg, tc.ak, err, tc.ok)
		}
	}
}
