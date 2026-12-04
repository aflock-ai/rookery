// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/source"
)

func weakTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// rawKeyVerifier is a functionary a `publickey` policy entry admits: what a
// masked-variable file key verifies as.
func rawKeyVerifier(t *testing.T) cryptoutil.Verifier {
	t.Helper()
	return cryptoutil.NewECDSAVerifier(&weakTestKey(t).PublicKey, crypto.SHA256)
}

// certVerifier is a self-signed leaf valid for the given window.
func certVerifier(t *testing.T, validity time.Duration) cryptoutil.Verifier {
	t.Helper()
	k := weakTestKey(t)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "signer"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(-time.Minute).Add(validity),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	v, err := cryptoutil.NewX509Verifier(cert, nil, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func passedBy(vs ...cryptoutil.Verifier) policy.PassedCollection {
	return policy.PassedCollection{Collection: source.CollectionVerificationResult{ValidFunctionaries: vs}}
}

// TestWeakSignerReport enumerates the signer kinds a passing step can rest on.
// A step is flagged only when no passing collection carries a short-lived
// certificate; a raw key and a long-lived certificate are both flagged, by kind.
func TestWeakSignerReport(t *testing.T) {
	raw := rawKeyVerifier(t)
	rawID, _ := raw.KeyID()
	longCert := certVerifier(t, 365*24*time.Hour)
	longID, _ := longCert.KeyID()
	fulcio := certVerifier(t, 10*time.Minute)
	edge := certVerifier(t, shortLivedCertMax+time.Second)

	steps := map[string]policy.StepResult{
		"raw":       {Step: "raw", Passed: []policy.PassedCollection{passedBy(raw)}},
		"long-cert": {Step: "long-cert", Passed: []policy.PassedCollection{passedBy(longCert)}},
		"keyless":   {Step: "keyless", Passed: []policy.PassedCollection{passedBy(fulcio)}},
		// One short-lived collection is enough: the step's verdict does not rest only on the raw key.
		"mixed-collections": {Step: "mixed-collections", Passed: []policy.PassedCollection{passedBy(raw), passedBy(fulcio)}},
		// A raw key countersigning a keyless envelope is not weak either.
		"countersigned": {Step: "countersigned", Passed: []policy.PassedCollection{passedBy(raw, fulcio)}},
		"just-over":     {Step: "just-over", Passed: []policy.PassedCollection{passedBy(edge)}},
		// A step with no passing collection passed nothing and is not this report's to describe.
		"failed": {Step: "failed"},
	}
	got := weakSignerReport(steps)
	byStep := map[string]WeakSignerStep{}
	for _, w := range got {
		byStep[w.Step] = w
	}
	if len(got) != 3 {
		t.Fatalf("flagged %d steps (%+v), want raw, long-cert and just-over", len(got), got)
	}
	if w := byStep["raw"]; len(w.Signers) != 1 || w.Signers[0].Kind != weakKindRawKey || w.Signers[0].KeyID != rawID {
		t.Fatalf("raw step: %+v", w)
	}
	if w := byStep["long-cert"]; len(w.Signers) != 1 || w.Signers[0].Kind != weakKindLongLivedCert || w.Signers[0].KeyID != longID {
		t.Fatalf("long-cert step: %+v", w)
	}
	if w := byStep["just-over"]; len(w.Signers) != 1 || w.Signers[0].Kind != weakKindLongLivedCert {
		t.Fatalf("a certificate valid one second over %s must be long-lived: %+v", shortLivedCertMax, w)
	}
	if got[0].Step > got[1].Step || got[1].Step > got[2].Step {
		t.Fatalf("report must be sorted by step: %+v", got)
	}
}

// TestWeakSignerReportExactBound: a certificate valid for exactly the bound is short-lived.
func TestWeakSignerReportExactBound(t *testing.T) {
	v := certVerifier(t, shortLivedCertMax)
	steps := map[string]policy.StepResult{"s": {Step: "s", Passed: []policy.PassedCollection{passedBy(v)}}}
	if got := weakSignerReport(steps); len(got) != 0 {
		t.Fatalf("a certificate valid for exactly %s is short-lived, got %+v", shortLivedCertMax, got)
	}
}

// TestWriteWeakSignerWarnings names the step, the kind and the keyless remedy,
// and says the verifier cannot tell where a raw key was kept.
func TestWriteWeakSignerWarnings(t *testing.T) {
	steps := map[string]policy.StepResult{"build": {Step: "build", Passed: []policy.PassedCollection{passedBy(rawKeyVerifier(t))}}}
	var buf bytes.Buffer
	writeWeakSignerWarnings(&buf, weakSignerReport(steps))
	out := buf.String()
	for _, want := range []string{`step "build"`, weakKindRawKey, "cannot tell", "keyless"} {
		if !strings.Contains(out, want) {
			t.Fatalf("warning %q is missing %q", out, want)
		}
	}
	buf.Reset()
	writeWeakSignerWarnings(&buf, nil)
	if buf.Len() != 0 {
		t.Fatalf("no weak step must print nothing, got %q", buf.String())
	}
}

// TestVerifyJSONNamesWeakSigners runs the verify command on evidence signed by
// a raw key (the offline fixture's publickey functionary, as a masked-variable
// key would be): it passes, and the verdict and stderr both name the step.
func TestVerifyJSONNamesWeakSigners(t *testing.T) {
	f := newOfflineVerifyFixture(t)
	artifact := filepath.Join(f.dir, "out.bin")
	if err := os.WriteFile(artifact, []byte("verified artifact\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const stepType = "https://aflock.ai/attestations/git/v0.1"
	evidence := f.collection(t, "build.att.json", "build", []string{stepType},
		fmt.Sprintf(`{"name":"out.bin","digest":{"sha256":%q}}`, artifactSHA256Hex(t, artifact)))
	stdout, stderr, err := f.verify(t, f.policy(t, "steps.signed.json", map[string][]string{"build": {stepType}}), "-a", evidence, "-f", artifact)
	if err != nil {
		t.Fatalf("verify: %v\n%s", err, stderr)
	}
	// The wire names are the contract a consumer reads; decoding into the same
	// type would not notice a rename.
	for _, field := range []string{`"weakSigners"`, `"keyId"`, `"kind": "raw-key"`} {
		if !strings.Contains(stdout, field) {
			t.Fatalf("verdict JSON is missing %s:\n%s", field, stdout)
		}
	}
	var v VerifyVerdict
	if err := json.Unmarshal([]byte(stdout), &v); err != nil {
		t.Fatalf("%v: %s", err, stdout)
	}
	if !v.Passed || len(v.WeakSigners) != 1 || v.WeakSigners[0].Step != "build" ||
		len(v.WeakSigners[0].Signers) != 1 || v.WeakSigners[0].Signers[0].Kind != weakKindRawKey || v.WeakSigners[0].Signers[0].KeyID != f.keyID {
		t.Fatalf("verdict weakSigners = %+v, want build signed by raw key %s", v.WeakSigners, f.keyID)
	}
	if !strings.Contains(stderr, `WARNING: step "build" passed on a raw-key signer`) {
		t.Fatalf("stderr does not flag the step:\n%s", stderr)
	}
}
