// jade:ring local

//go:build !(js && wasm)

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	attpolicy "github.com/aflock-ai/rookery/attestation/policy"
)

type testKey struct {
	priv *ecdsa.PrivateKey
	pem  []byte
	id   string
}

func newTestKey(t *testing.T) testKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	v, err := cryptoutil.NewVerifierFromReader(bytes.NewReader(p))
	if err != nil {
		t.Fatal(err)
	}
	id, err := v.KeyID()
	if err != nil {
		t.Fatal(err)
	}
	return testKey{priv: priv, pem: p, id: id}
}

// policyFor builds the sandbox's hygiene policy around one Rego module,
// trusting `functionary` for evidence, and signs it with each of `signers`.
func policyFor(t *testing.T, functionary testKey, rego string, signers ...testKey) []byte {
	t.Helper()
	doc := map[string]any{
		"expires":    "2030-01-01T00:00:00Z",
		"publickeys": map[string]any{functionary.id: map[string]any{"keyid": functionary.id, "key": base64.StdEncoding.EncodeToString(functionary.pem)}},
		"steps": map[string]any{"hygiene": map[string]any{
			"name":          "hygiene",
			"functionaries": []any{map[string]any{"type": "publickey", "publickeyid": functionary.id}},
			"attestations": []any{map[string]any{
				"type":         "https://aflock.ai/attestations/command-run/v0.2",
				"regopolicies": []any{map[string]any{"name": "p", "module": base64.StdEncoding.EncodeToString([]byte(rego))}},
			}},
		}},
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(signers) == 0 {
		out, err := json.Marshal(dsse.Envelope{PayloadType: attpolicy.PolicyPredicate, Payload: body, Signatures: []dsse.Signature{}})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	var ss []cryptoutil.Signer
	for _, s := range signers {
		ss = append(ss, cryptoutil.NewECDSASigner(s.priv, crypto.SHA256))
	}
	env, err := dsse.Sign(attpolicy.PolicyPredicate, bytes.NewReader(body), dsse.SignWithSigners(ss...))
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

const exit0 = "package commandrun\n\ndeny[msg] {\n  input.exitcode != 0\n  msg := \"the check did not exit 0\"\n}\n"

func TestCheckAcceptsAnOwnerSignedPolicy(t *testing.T) {
	agent, owner := newTestKey(t), newTestKey(t)
	res := checkCore(context.Background(), policyFor(t, agent, exit0, owner), owner.pem)
	if !res.Enforceable {
		t.Fatalf("want enforceable, got %+v", res)
	}
	if len(res.Steps) != 1 || res.Steps[0] != "hygiene" {
		t.Fatalf("steps = %v", res.Steps)
	}
}

// Every refusal below is shown failing on a known-bad input.
func TestCheckRefuses(t *testing.T) {
	agent, owner, other := newTestKey(t), newTestKey(t), newTestKey(t)
	cases := []struct {
		name   string
		policy []byte
		key    []byte
		want   string
	}{
		{"wrong owner key", policyFor(t, agent, exit0, owner), other.pem, "does not verify"},
		{"no signature", policyFor(t, agent, exit0), owner.pem, "exactly one signature"},
		{"two signatures", policyFor(t, agent, exit0, owner, agent), owner.pem, "exactly one signature"},
		{"http.send", policyFor(t, agent, "package commandrun\n\ndeny[msg] {\n  r := http.send({\"method\": \"get\", \"url\": \"https://example.com\"})\n  msg := \"net\"\n}\n", owner), owner.pem, "http.send"},
		{"net.lookup_ip_addr", policyFor(t, agent, "package commandrun\n\ndeny[msg] {\n  net.lookup_ip_addr(\"example.com\")\n  msg := \"dns\"\n}\n", owner), owner.pem, "net.lookup_ip_addr"},
		{"bad rego", policyFor(t, agent, "package commandrun\n\ndeny[msg] {\n", owner), owner.pem, "Rego"},
		{"a public key with no key material", nullKey(t, policyFor(t, agent, exit0), owner), owner.pem, "public keys do not load"},
		{"not an envelope", []byte(`{"steps":{}}`), owner.pem, "not a DSSE envelope"},
		{"not json", []byte(`nope`), owner.pem, "not a DSSE envelope"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := checkCore(context.Background(), c.policy, c.key)
			if res.Enforceable {
				t.Fatalf("want refused, got enforceable: %+v", res)
			}
			if !strings.Contains(strings.Join(res.Errors, "\n"), c.want) {
				t.Fatalf("errors %q do not mention %q", res.Errors, c.want)
			}
		})
	}
}

// nullKey re-signs a policy with its publickeys[].key set to null, as
// `cilock policy from-bundles` writes it when no -k is given.
func nullKey(t *testing.T, unsigned []byte, owner testKey) []byte {
	t.Helper()
	var env dsse.Envelope
	if err := json.Unmarshal(unsigned, &env); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(env.Payload, &doc); err != nil {
		t.Fatal(err)
	}
	for _, k := range doc["publickeys"].(map[string]any) {
		k.(map[string]any)["key"] = nil
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := dsse.Sign(attpolicy.PolicyPredicate, bytes.NewReader(body), dsse.SignWithSigners(cryptoutil.NewECDSASigner(owner.priv, crypto.SHA256)))
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
