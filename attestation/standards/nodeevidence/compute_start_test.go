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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// compute-start/v1 (start-attestation.md SA-D3): the owner's passkey signs the start's digest, and anyone holding the
// statement can check that signature offline. Each refusal below is something an attacker would try.

func startBody() ComputeStartBody {
	return ComputeStartBody{
		TenantID: grantTenant, WorkspaceID: "6f7a8b9c-0d1e-4f2a-b3c4-d5e6f7a8b9c0", StartID: "7a8b9c0d-1e2f-4a3b-84c5-d6e7f8a9b0c1",
		OwnerUserID: grantUser, MembershipID: "9c0d1e2f-3a4b-4c5d-8e6f-7a8b9c0d1e2f", AWSAccountID: "579184888821",
		Region: "us-east-1", LaunchTemplateID: "lt-0123456789abcdef0", LaunchTemplateVersion: "7",
		ImageID: "ami-062f04d87b8e80499", EnrollBy: "2026-12-10T22:15:00Z", Nonce: strings.Repeat("A", 43),
	}
}

// passkey is a software authenticator for one algorithm.
type passkey struct {
	alg  int
	sign func(msg []byte) []byte
	spki []byte
}

func es256Key(t *testing.T) passkey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return passkey{COSEAlgES256, func(msg []byte) []byte {
		h := sha256.Sum256(msg)
		s, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
		return s
	}, der}
}

func ed25519Key(seed byte) passkey {
	k := ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(rune(seed)), 32)))
	der, _ := x509.MarshalPKIXPublicKey(k.Public())
	return passkey{COSEAlgEdDSA, func(msg []byte) []byte { return ed25519.Sign(k, msg) }, der}
}

func rsaKey(t *testing.T, bits int) passkey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return passkey{COSEAlgRS256, func(msg []byte) []byte {
		h := sha256.Sum256(msg)
		s, _ := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h[:])
		return s
	}, der}
}

// assertion is what a browser and authenticator return for body: clientData, authenticator data and the signature,
// with the edits a test makes before signing.
type assertionEdits struct {
	clientData map[string]any
	rpID       string
	flags      byte
}

func signStart(t *testing.T, body ComputeStartBody, k passkey, edit func(*assertionEdits)) ComputeStart {
	t.Helper()
	digest, err := StartDigest(body)
	if err != nil {
		t.Fatal(err)
	}
	e := assertionEdits{
		clientData: map[string]any{"type": "webauthn.get", "challenge": b64url.EncodeToString(digest), "origin": "https://platform.example.test", "crossOrigin": false},
		rpID:       "platform.example.test", flags: authFlagUP | authFlagUV,
	}
	if edit != nil {
		edit(&e)
	}
	cdj, _ := json.Marshal(e.clientData)
	rp := sha256.Sum256([]byte(e.rpID))
	ad := append(append(rp[:], e.flags), 0, 0, 0, 9)
	cdh := sha256.Sum256(cdj)
	sig := k.sign(append(append([]byte{}, ad...), cdh[:]...))
	return ComputeStart{
		Start: body, AAL: "aal2", StepUpAt: time.Date(2026, 12, 10, 22, 0, 0, 0, time.UTC),
		Assertion: WebAuthnAssertion{
			RPID: "platform.example.test", Origin: "https://platform.example.test", CredentialID: b64url.EncodeToString([]byte("cred-1")),
			AuthenticatorData: b64url.EncodeToString(ad), ClientDataJSON: b64url.EncodeToString(cdj),
			Signature: b64url.EncodeToString(sig), PublicKeySPKI: b64url.EncodeToString(k.spki), Algorithm: k.alg,
		},
	}
}

func TestComputeStartRoundTripsForEveryPasskeyAlgorithm(t *testing.T) {
	for name, k := range map[string]passkey{"ES256": es256Key(t), "EdDSA": ed25519Key(1), "RS256": rsaKey(t, 2048)} {
		p := signStart(t, startBody(), k, nil)
		b, err := NewComputeStartStatement(p)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := ParseComputeStartStatement(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Start != p.Start || !got.StepUpAt.Equal(p.StepUpAt) {
			t.Fatalf("%s: parsed back %+v", name, got)
		}
	}
}

type startVector struct {
	Statement string `json:"statement"`
}

// The builder writes the golden statement byte for byte (Ed25519 signs deterministically). A change to these bytes is
// a change to the predicate, which is when its version moves. COMPUTE_START_WRITE_GOLDEN=1 rewrites it.
func TestComputeStartStatementMatchesTheGoldenVector(t *testing.T) {
	got, err := NewComputeStartStatement(signStart(t, startBody(), ed25519Key(7), nil))
	if err != nil {
		t.Fatal(err)
	}
	const path = "testdata/compute_start_v1.json"
	if os.Getenv("COMPUTE_START_WRITE_GOLDEN") == "1" {
		out, _ := json.MarshalIndent(startVector{Statement: string(got)}, "", "  ")
		if err := os.WriteFile(path, append(out, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v startVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if string(got) != v.Statement {
		t.Fatalf("statement drifted from the golden vector:\n got %s\nwant %s", got, v.Statement)
	}
	if _, err := ParseComputeStartStatement([]byte(v.Statement)); err != nil {
		t.Fatal(err)
	}
}

// Every forgery or mismatch an attacker could hand a verifier is refused, offline, by the assertion check alone.
func TestComputeStartAssertionRefusesAForgedOrMismatchedSignature(t *testing.T) {
	k := es256Key(t)
	other := es256Key(t)
	for name, mk := range map[string]func() ComputeStart{
		"a signature over another start": func() ComputeStart {
			p := signStart(t, startBody(), k, nil)
			p.Start.ImageID = "ami-0aaaaaaaaaaaaaaaa" // the instance's AMI, not the one the person approved
			return p
		},
		"another workspace's start": func() ComputeStart {
			p := signStart(t, startBody(), k, nil)
			p.Start.WorkspaceID = "1f2e3d4c-5b6a-4978-8a9b-0c1d2e3f4a5b"
			return p
		},
		"a signature by another key": func() ComputeStart {
			p := signStart(t, startBody(), k, nil)
			p.Assertion.PublicKeySPKI = b64url.EncodeToString(other.spki)
			return p
		},
		"no user verification": func() ComputeStart {
			return signStart(t, startBody(), k, func(e *assertionEdits) { e.flags = authFlagUP })
		},
		"no user presence": func() ComputeStart {
			return signStart(t, startBody(), k, func(e *assertionEdits) { e.flags = authFlagUV })
		},
		"another relying party": func() ComputeStart {
			return signStart(t, startBody(), k, func(e *assertionEdits) { e.rpID = "evil.example.com" })
		},
		"a registration, not an assertion": func() ComputeStart {
			return signStart(t, startBody(), k, func(e *assertionEdits) { e.clientData["type"] = "webauthn.create" })
		},
		"another origin in clientData": func() ComputeStart {
			return signStart(t, startBody(), k, func(e *assertionEdits) { e.clientData["origin"] = "https://evil.example.com" })
		},
		"cross-origin": func() ComputeStart {
			return signStart(t, startBody(), k, func(e *assertionEdits) { e.clientData["crossOrigin"] = true })
		},
		"an embedding top origin": func() ComputeStart {
			return signStart(t, startBody(), k, func(e *assertionEdits) { e.clientData["topOrigin"] = "https://evil.example.com" })
		},
		"an ES256 key declared RS256": func() ComputeStart {
			p := signStart(t, startBody(), k, nil)
			p.Assertion.Algorithm = COSEAlgRS256
			return p
		},
		"a 1024-bit RSA key": func() ComputeStart { return signStart(t, startBody(), rsaKey(t, 1024), nil) },
	} {
		t.Run(name, func(t *testing.T) {
			p := mk()
			if err := p.VerifyAssertion(); err == nil {
				t.Fatal("verified")
			}
			if _, err := NewComputeStartStatement(p); err == nil {
				t.Fatal("the platform would have signed it")
			}
		})
	}
}

// Every way a statement can be malformed is refused by the parser. Each case edits a valid statement as JSON, so the
// builder's own checks cannot hide a parser gap.
func TestComputeStartStatementRefuses(t *testing.T) {
	good, err := NewComputeStartStatement(signStart(t, startBody(), ed25519Key(3), nil))
	if err != nil {
		t.Fatal(err)
	}
	s := string(good)
	digest, _ := StartDigest(startBody())
	other := strings.Repeat("0", 64)
	for name, bad := range map[string]string{
		"another subject digest":    strings.Replace(s, b64hex(digest), other, 1),
		"another predicate type":    strings.Replace(s, "compute-start/v1", "compute-start/v2", 1),
		"another subject name":      strings.Replace(s, `"name":"compute-start"`, `"name":"node-registration"`, 1),
		"an extra predicate member": strings.Replace(s, `"aal":"aal2"`, `"aal":"aal2","note":"x"`, 1),
		"a case-folded member":      strings.Replace(s, `"aal":"aal2"`, `"AAL":"aal2"`, 1),
		"a duplicated member":       strings.Replace(s, `"aal":"aal2"`, `"aal":"aal1","aal":"aal2"`, 1),
		"aal1":                      strings.Replace(s, `"aal":"aal2"`, `"aal":"aal1"`, 1),
		"step-up not in UTC":        strings.Replace(s, `"step_up_at":"2026-12-10T22:00:00Z"`, `"step_up_at":"2026-12-10T17:00:00-05:00"`, 1),
		"enroll_by not in UTC":      strings.Replace(s, `"enroll_by":"2026-12-10T22:15:00Z"`, `"enroll_by":"2026-12-10T17:15:00-05:00"`, 1),
		"a missing nonce":           strings.Replace(s, `,"nonce":"`+strings.Repeat("A", 43)+`"`, "", 1),
		"an origin off the rp id":   strings.Replace(s, `"origin":"https://platform.example.test"`, `"origin":"https://evil.example.com"`, 1),
		"padded base64":             strings.Replace(s, `"credential_id":"Y3JlZC0x"`, `"credential_id":"Y3JlZC0x=="`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if bad == s {
				t.Fatal("the edit did not apply")
			}
			if _, err := ParseComputeStartStatement([]byte(bad)); err == nil {
				t.Fatal("parsed")
			}
		})
	}
}

func b64hex(d []byte) string {
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(d))
	for _, c := range d {
		out = append(out, hexdigits[c>>4], hexdigits[c&15])
	}
	return string(out)
}

func TestComputeStartSchemaNamesEveryMember(t *testing.T) {
	raw, err := json.Marshal(ComputeStartSchema())
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"launch_template_version", "image_id", "enroll_by", "public_key_spki", "client_data_json", "step_up_at"} {
		if !strings.Contains(string(raw), `"`+m+`"`) {
			t.Fatalf("schema does not name %s", m)
		}
	}
}

// The emitted schema's patterns are the validator's: a jsonschema tag splits on commas, so a quantifier with one
// would be cut and the schema would refuse what the parser accepts.
func TestComputeStartSchemaAcceptsWhatTheParserAccepts(t *testing.T) {
	raw, err := json.Marshal(ComputeStartSchema())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Defs map[string]struct {
			Properties map[string]struct {
				Pattern   string `json:"pattern"`
				MaxLength *int   `json:"maxLength"`
			} `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	body := startBody()
	values := map[string]string{"tenant_id": body.TenantID, "workspace_id": body.WorkspaceID, "start_id": body.StartID,
		"owner_user_id": body.OwnerUserID, "membership_id": body.MembershipID, "aws_account_id": body.AWSAccountID,
		"region": body.Region, "launch_template_id": body.LaunchTemplateID, "launch_template_version": body.LaunchTemplateVersion,
		"image_id": body.ImageID, "nonce": body.Nonce}
	props := doc.Defs["ComputeStartBody"].Properties
	for name, v := range values {
		pat := props[name].Pattern
		if pat == "" {
			t.Fatalf("schema has no pattern for %s", name)
		}
		if !regexp.MustCompile(pat).MatchString(v) {
			t.Fatalf("schema pattern %q for %s refuses %q, which the parser accepts", pat, name, v)
		}
	}
	if ml := props["launch_template_version"].MaxLength; ml == nil || *ml != 9 {
		t.Fatalf("launch_template_version maxLength = %v, want 9", ml)
	}
}

// A direct caller of VerifyAssertion gets the parser's canonical-encoding rule: a signature with a trailing newline,
// which the base64 decoder would read around, is refused.
func TestVerifyAssertionRefusesANonCanonicalEncoding(t *testing.T) {
	p := signStart(t, startBody(), ed25519Key(5), nil)
	if err := p.VerifyAssertion(); err != nil {
		t.Fatal(err)
	}
	p.Assertion.Signature += "\n"
	if err := p.VerifyAssertion(); err == nil {
		t.Fatal("a signature with a trailing newline verified")
	}
}
