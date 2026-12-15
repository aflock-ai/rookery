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

package policy

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rawKeyNoLowerBound = "raw-key signatures carry no lower bound on signing time"

// freshnessWorld is one trusted TSA (FakeTimestamper issues and verifies a
// token for exactly one instant, so the TSA is the set of instants it is
// asked about) and a verify clock.
type freshnessWorld struct {
	now, old time.Time
}

func newFreshnessWorld() freshnessWorld {
	now := time.Now().Truncate(time.Second)
	return freshnessWorld{now: now, old: now.Add(-40 * 24 * time.Hour)}
}

func (w freshnessWorld) tsa() []timestamp.TimestampVerifier {
	return []timestamp.TimestampVerifier{timestamp.FakeTimestamper{T: w.old}, timestamp.FakeTimestamper{T: w.now}}
}

// restamp is the replay: it drops every token on the envelope and asks the
// TSA for a fresh one over the SAME signature bytes. It never touches a key.
func restamp(t *testing.T, env dsse.Envelope, at time.Time) dsse.Envelope {
	t.Helper()
	out := env
	out.Signatures = make([]dsse.Signature, len(env.Signatures))
	for i, sig := range env.Signatures {
		tok, err := timestamp.FakeTimestamper{T: at}.Timestamp(context.Background(), bytes.NewReader(sig.Signature))
		require.NoError(t, err)
		sig.Timestamps = []dsse.SignatureTimestamp{{Type: dsse.TimestampRFC3161, Data: tok}}
		out.Signatures[i] = sig
	}
	return out
}

// verifyAsSource runs the real DSSE verify and shapes its passing verifiers
// and TSA times into the CollectionVerificationResult the policy triages, as
// source.VerifiedSource does.
func (w freshnessWorld) verifyAsSource(t *testing.T, env dsse.Envelope, opts ...dsse.VerificationOption) source.CollectionVerificationResult {
	t.Helper()
	opts = append(opts, dsse.VerifyWithTimestampVerifiers(w.tsa()...), dsse.VerifyWithThreshold(1))
	checked, err := env.Verify(opts...)
	require.NoError(t, err)
	res := source.CollectionVerificationResult{
		CollectionEnvelope:        source.CollectionEnvelope{Statement: intoto.Statement{PredicateType: attestation.CollectionType}},
		VerifiedTimestampsByKeyID: map[string][]time.Time{},
	}
	for _, cv := range checked {
		if cv.Error != nil {
			continue
		}
		kid, err := cv.Verifier.KeyID()
		require.NoError(t, err)
		res.Verifiers = append(res.Verifiers, cv.Verifier)
		res.VerifiedTimestampsByKeyID[kid] = append(res.VerifiedTimestampsByKeyID[kid], cv.VerifiedTimestamps...)
	}
	require.NotEmpty(t, res.Verifiers, "the signature itself must verify")
	return res
}

func triage(step Step, stmt source.CollectionVerificationResult, bundles map[string]TrustBundle) StepResult {
	return step.checkFunctionaries(context.Background(), nil, []source.CollectionVerificationResult{stmt}, bundles)
}

func requireFreshnessRefused(t *testing.T, res StepResult, contains string) {
	t.Helper()
	assert.Empty(t, res.Passed)
	require.Len(t, res.Rejected, 1)
	assert.Contains(t, res.Rejected[0].Reason.Error(), contains)
}

func requireAccepted(t *testing.T, res StepResult) {
	t.Helper()
	for _, r := range res.Rejected {
		t.Logf("rejected: %v", r.Reason)
	}
	assert.Len(t, res.Passed, 1)
	assert.Empty(t, res.Rejected)
}

type rawKeySigner struct {
	signer   cryptoutil.Signer
	verifier cryptoutil.Verifier
	id       string
}

func newRawKeySigner(t *testing.T) rawKeySigner {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	v := cryptoutil.NewECDSAVerifier(&priv.PublicKey, crypto.SHA256)
	id, err := v.KeyID()
	require.NoError(t, err)
	return rawKeySigner{signer: cryptoutil.NewECDSASigner(priv, crypto.SHA256), verifier: v, id: id}
}

func signStamped(t *testing.T, at time.Time, signers ...cryptoutil.Signer) dsse.Envelope {
	t.Helper()
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader([]byte(`{"evidence":"scan"}`)),
		dsse.SignWithSigners(signers...), dsse.SignWithTimestampers(timestamp.FakeTimestamper{T: at}))
	require.NoError(t, err)
	return env
}

// certSigner is a CA and a leaf valid over [notBefore, notAfter].
type certSigner struct {
	ca      *x509.Certificate
	signer  cryptoutil.Signer
	bundles map[string]TrustBundle
}

func newCertSigner(t *testing.T, notBefore, notAfter time.Time) certSigner {
	t.Helper()
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Corp CA"},
		NotBefore: notBefore.Add(-24 * time.Hour), NotAfter: notAfter.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	leafPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "builder", Organization: []string{"Corp"}},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafPriv.PublicKey, caPriv)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	s, err := cryptoutil.NewSigner(leafPriv, cryptoutil.SignWithCertificate(leaf))
	require.NoError(t, err)
	return certSigner{ca: ca, signer: s, bundles: map[string]TrustBundle{"corp": {Root: ca}}}
}

func corpFunctionary() Functionary {
	return Functionary{Type: "root", CertConstraint: CertConstraint{
		Roots: []string{"corp"}, CommonName: AllowAllConstraint,
		DNSNames: []string{}, Emails: []string{}, Organizations: []string{AllowAllConstraint}, URIs: []string{},
	}}
}

func flagOff(t *testing.T) { withHardening(t, HardeningOptions{}) }
func flagOn(t *testing.T)  { withHardening(t, HardeningOptions{EnforceTimestampSignerFreshness: true}) }

// TestTimestampSignerFreshness_RawKeyReplay reproduces the replay: maxAge judges
// the TSA time, and an RFC 3161 token is an unsigned attribute over the
// signature bytes, so a holder of an old raw-key envelope can swap its token
// for a fresh one and pass maxAge without the key.
func TestTimestampSignerFreshness_RawKeyReplay(t *testing.T) {
	w := newFreshnessWorld()
	k := newRawKeySigner(t)
	step := Step{Name: "scan", Functionaries: []Functionary{{Type: "publickey", PublicKeyID: k.id}},
		TimestampConstraint: &TimestampConstraint{MaxAge: "720h"}}

	old := signStamped(t, w.old, k.signer)
	replayed := restamp(t, old, w.now)
	require.Equal(t, old.Signatures[0].Signature, replayed.Signatures[0].Signature, "the replay reuses the signature bytes")
	require.Equal(t, old.Payload, replayed.Payload)

	t.Run("flag off: the old token is refused by maxAge", func(t *testing.T) {
		flagOff(t)
		requireFreshnessRefused(t, triage(step, w.verifyAsSource(t, old, dsse.VerifyWithVerifiers(k.verifier)), nil), "exceeding the policy's maxAge")
	})
	t.Run("flag off: the same envelope with a fresh token is accepted (replay reproduced)", func(t *testing.T) {
		flagOff(t)
		requireAccepted(t, triage(step, w.verifyAsSource(t, replayed, dsse.VerifyWithVerifiers(k.verifier)), nil))
		t.Logf("REPRODUCED REPLAY: 40-day-old raw-key evidence passed maxAge 720h after its RFC 3161 token was swapped for a fresh one; no key was used")
	})
	t.Run("flag on: the re-stamped raw-key envelope is refused", func(t *testing.T) {
		flagOn(t)
		requireFreshnessRefused(t, triage(step, w.verifyAsSource(t, replayed, dsse.VerifyWithVerifiers(k.verifier)), nil), rawKeyNoLowerBound+", so maxAge cannot be enforced; sign keylessly or drop maxAge")
	})
	t.Run("flag on: a freshly signed raw-key envelope is refused too", func(t *testing.T) {
		flagOn(t)
		fresh := signStamped(t, w.now, k.signer)
		requireFreshnessRefused(t, triage(step, w.verifyAsSource(t, fresh, dsse.VerifyWithVerifiers(k.verifier)), nil), rawKeyNoLowerBound)
	})
}

// TestTimestampSignerFreshness_LongLivedCert: a year-long certificate lets a
// fresh token land anywhere in its validity, so NotBefore says nothing about
// the last 30 days.
func TestTimestampSignerFreshness_LongLivedCert(t *testing.T) {
	w := newFreshnessWorld()
	c := newCertSigner(t, w.now.Add(-365*24*time.Hour), w.now.Add(30*24*time.Hour))
	step := Step{Name: "scan", Functionaries: []Functionary{corpFunctionary()},
		TimestampConstraint: &TimestampConstraint{MaxAge: "720h"}}
	old := signStamped(t, w.old, c.signer)
	replayed := restamp(t, old, w.now)

	t.Run("flag off: old token refused", func(t *testing.T) {
		flagOff(t)
		requireFreshnessRefused(t, triage(step, w.verifyAsSource(t, old, dsse.VerifyWithRoots(c.ca)), c.bundles), "exceeding the policy's maxAge")
	})
	t.Run("flag off: re-stamped accepted", func(t *testing.T) {
		flagOff(t)
		requireAccepted(t, triage(step, w.verifyAsSource(t, replayed, dsse.VerifyWithRoots(c.ca)), c.bundles))
	})
	t.Run("flag on: re-stamped refused", func(t *testing.T) {
		flagOn(t)
		requireFreshnessRefused(t, triage(step, w.verifyAsSource(t, replayed, dsse.VerifyWithRoots(c.ca)), c.bundles), "NotBefore")
	})
}

// TestTimestampSignerFreshness_ShortLivedCert: a keyless-style certificate issued
// minutes ago bounds the signing time from below, so it passes either way.
func TestTimestampSignerFreshness_ShortLivedCert(t *testing.T) {
	w := newFreshnessWorld()
	c := newCertSigner(t, w.now.Add(-5*time.Minute), w.now.Add(5*time.Minute))
	step := Step{Name: "scan", Functionaries: []Functionary{corpFunctionary()},
		TimestampConstraint: &TimestampConstraint{MaxAge: "720h"}}
	env := signStamped(t, w.now, c.signer)
	for name, set := range map[string]func(*testing.T){"flag off": flagOff, "flag on": flagOn} {
		t.Run(name, func(t *testing.T) {
			set(t)
			requireAccepted(t, triage(step, w.verifyAsSource(t, env, dsse.VerifyWithRoots(c.ca)), c.bundles))
		})
	}
}

// TestTimestampSignerFreshness_NotBefore: notBefore is a lower bound too, so a
// fresh token on old evidence fakes "signed after X" the same way.
func TestTimestampSignerFreshness_NotBefore(t *testing.T) {
	w := newFreshnessWorld()
	window := &TimestampConstraint{NotBefore: mt(w.now.Add(-10 * 24 * time.Hour))}

	t.Run("raw key", func(t *testing.T) {
		k := newRawKeySigner(t)
		step := Step{Name: "scan", Functionaries: []Functionary{{Type: "publickey", PublicKeyID: k.id}}, TimestampConstraint: window}
		old := signStamped(t, w.old, k.signer)
		replayed := restamp(t, old, w.now)
		t.Run("flag off: old token refused by notBefore", func(t *testing.T) {
			flagOff(t)
			requireFreshnessRefused(t, triage(step, w.verifyAsSource(t, old, dsse.VerifyWithVerifiers(k.verifier)), nil), "before the policy's notBefore")
		})
		t.Run("flag off: re-stamped accepted (replay reproduced)", func(t *testing.T) {
			flagOff(t)
			requireAccepted(t, triage(step, w.verifyAsSource(t, replayed, dsse.VerifyWithVerifiers(k.verifier)), nil))
			t.Logf("REPRODUCED REPLAY: raw-key evidence signed 40 days ago passed notBefore (10 days ago) after a token swap; no key was used")
		})
		t.Run("flag on: re-stamped refused", func(t *testing.T) {
			flagOn(t)
			requireFreshnessRefused(t, triage(step, w.verifyAsSource(t, replayed, dsse.VerifyWithVerifiers(k.verifier)), nil), rawKeyNoLowerBound+", so notBefore cannot be enforced")
		})
	})

	t.Run("long-lived cert", func(t *testing.T) {
		c := newCertSigner(t, w.now.Add(-365*24*time.Hour), w.now.Add(30*24*time.Hour))
		step := Step{Name: "scan", Functionaries: []Functionary{corpFunctionary()}, TimestampConstraint: window}
		replayed := restamp(t, signStamped(t, w.old, c.signer), w.now)
		t.Run("flag off: re-stamped accepted", func(t *testing.T) {
			flagOff(t)
			requireAccepted(t, triage(step, w.verifyAsSource(t, replayed, dsse.VerifyWithRoots(c.ca)), c.bundles))
		})
		t.Run("flag on: re-stamped refused", func(t *testing.T) {
			flagOn(t)
			requireFreshnessRefused(t, triage(step, w.verifyAsSource(t, replayed, dsse.VerifyWithRoots(c.ca)), c.bundles), "earlier than the policy's notBefore")
		})
	})

	t.Run("short-lived cert", func(t *testing.T) {
		c := newCertSigner(t, w.now.Add(-5*time.Minute), w.now.Add(5*time.Minute))
		step := Step{Name: "scan", Functionaries: []Functionary{corpFunctionary()}, TimestampConstraint: window}
		env := signStamped(t, w.now, c.signer)
		for name, set := range map[string]func(*testing.T){"flag off": flagOff, "flag on": flagOn} {
			t.Run(name, func(t *testing.T) {
				set(t)
				requireAccepted(t, triage(step, w.verifyAsSource(t, env, dsse.VerifyWithRoots(c.ca)), c.bundles))
			})
		}
	})
}

// TestTimestampSignerFreshness_NoLowerBound: the flag reads maxAge and notBefore
// only. A notAfter-only window and an unconstrained step behave the same in
// both modes.
func TestTimestampSignerFreshness_NoLowerBound(t *testing.T) {
	w := newFreshnessWorld()
	k := newRawKeySigner(t)
	replayed := restamp(t, signStamped(t, w.old, k.signer), w.now)
	f := []Functionary{{Type: "publickey", PublicKeyID: k.id}}
	steps := map[string]Step{
		"notAfter only": {Name: "scan", Functionaries: f, TimestampConstraint: &TimestampConstraint{NotAfter: mt(w.now.Add(time.Hour))}},
		"no constraint": {Name: "scan", Functionaries: f},
	}
	for sname, step := range steps {
		for mname, set := range map[string]func(*testing.T){"flag off": flagOff, "flag on": flagOn} {
			t.Run(sname+"/"+mname, func(t *testing.T) {
				set(t)
				requireAccepted(t, triage(step, w.verifyAsSource(t, replayed, dsse.VerifyWithVerifiers(k.verifier)), nil))
			})
		}
	}
}

// TestTimestampSignerFreshness_Threshold: every counted signer must meet the rule,
// not just the one that satisfied the step-level check. A fresh keyless
// signature must not carry a raw-key countersignature over a two-person rule.
func TestTimestampSignerFreshness_Threshold(t *testing.T) {
	w := newFreshnessWorld()
	c := newCertSigner(t, w.now.Add(-5*time.Minute), w.now.Add(5*time.Minute))
	k := newRawKeySigner(t)
	step := Step{Name: "release", Threshold: 2,
		Functionaries:       []Functionary{corpFunctionary(), {Type: "publickey", PublicKeyID: k.id}},
		TimestampConstraint: &TimestampConstraint{MaxAge: "720h"}}
	env := signStamped(t, w.now, c.signer, k.signer)
	verify := func(t *testing.T) source.CollectionVerificationResult {
		return w.verifyAsSource(t, env, dsse.VerifyWithRoots(c.ca), dsse.VerifyWithVerifiers(k.verifier))
	}

	t.Run("flag off: two signers counted", func(t *testing.T) {
		flagOff(t)
		requireAccepted(t, triage(step, verify(t), c.bundles))
	})
	t.Run("flag on: the raw key is not counted", func(t *testing.T) {
		flagOn(t)
		res := triage(step, verify(t), c.bundles)
		requireFreshnessRefused(t, res, rawKeyNoLowerBound)
		var thr ErrFunctionaryThresholdNotMet
		require.ErrorAs(t, res.Rejected[0].Reason, &thr)
		assert.Equal(t, 1, thr.Matched)
	})
}

// TestTimestampSignerFreshness_LoadWarning: independent of the flag, a step that
// sets maxAge and trusts a publickey functionary warns once at policy load.
func TestTimestampSignerFreshness_LoadWarning(t *testing.T) {
	forget := func() {
		globWarnSeen.Range(func(k, _ any) bool {
			if s, ok := k.(string); ok && len(s) > len(maxAgePublicKeyWarnKey) && s[:len(maxAgePublicKeyWarnKey)] == maxAgePublicKeyWarnKey {
				globWarnSeen.Delete(k)
			}
			return true
		})
	}
	forget()
	t.Cleanup(forget)

	p := Policy{Steps: map[string]Step{
		"scan": {Name: "scan", Functionaries: []Functionary{{Type: "publickey", PublicKeyID: "key-1"}},
			TimestampConstraint: &TimestampConstraint{MaxAge: "24h"}},
		"build": {Name: "build", Functionaries: []Functionary{{Type: "publickey", PublicKeyID: "key-1"}},
			TimestampConstraint: &TimestampConstraint{NotBefore: mt(time.Unix(0, 0))}},
	}}
	cap := installWarnCapture(t)
	require.NoError(t, p.Validate())
	assert.True(t, cap.sawContaining(`step "scan" sets timestampConstraint.maxAge`), "%v", cap.lines)
	assert.False(t, cap.sawContaining(`step "build"`), "a step without maxAge must not warn")

	again := installWarnCapture(t)
	require.NoError(t, p.Validate())
	assert.False(t, again.sawContaining("timestampConstraint.maxAge"), "the warning fires once per process")
}
