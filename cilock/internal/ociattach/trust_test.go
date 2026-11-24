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

package ociattach

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle/bundletest"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/require"
)

// sharedCA is one CA that issues a leaf to anyone who asks, as Fulcio does,
// and one timestamp authority every signer under it uses.
type sharedCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	tsa  *bundletest.TSA
}

func newSharedCA(t *testing.T) sharedCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "shared ca"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return sharedCA{cert: cert, key: key, tsa: bundletest.NewTSA(t)}
}

// vsa is a VSA signed by a fresh leaf the CA issued to email (a SAN with no
// common name, as Fulcio issues), timestamped at its timeVerified, later than
// every vsa made before it.
func (c sharedCA) vsa(t *testing.T, email string, d name.Digest, result string) dsse.Envelope {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		NotBefore:    time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		EmailAddresses: []string{email},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	base, err := cryptoutil.NewSigner(key)
	require.NoError(t, err)
	signer, err := cryptoutil.NewX509Signer(base, leaf, nil, nil)
	require.NoError(t, err)

	tv := time.Now().Add(-time.Hour + time.Duration(vsaClock.Add(1))*time.Second)
	stmt, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v0.1",
		"subject":       []any{map[string]any{"name": "image", "digest": map[string]string{"sha256": hexOf(d)}}},
		"predicateType": bundletest.VSAType,
		"predicate":     map[string]any{"verificationResult": result, "timeVerified": tv.Format(time.RFC3339Nano)},
	})
	require.NoError(t, err)
	env, err := dsse.Sign("application/vnd.in-toto+json", bytes.NewReader(stmt),
		dsse.SignWithSigners(signer), dsse.SignWithTimestampers(c.tsa.At(tv)))
	require.NoError(t, err)
	return env
}

// trust is ReplaceTrust in this CA and its timestamp authority, pinning
// emails (none pins nobody).
func (c sharedCA) trust(emails ...string) ReplaceTrust {
	return ReplaceTrust{
		Roots:      []*x509.Certificate{c.cert},
		Emails:     emails,
		Timestamps: []timestamp.TimestampVerifier{timestamp.NewVerifier(timestamp.VerifyWithCerts([]*x509.Certificate{c.tsa.Root}))},
	}
}

// A shared CA issues to anyone, so chaining to it says nothing about who
// signed. Only a certificate naming a pinned signer vouches; a root with no
// pinned signer, or a pin that a "*" or empty value widens to anyone, vouches
// for nothing.
func TestReplaceTrustUnderASharedCAVouchesOnlyForAPinnedSigner(t *testing.T) {
	d, err := name.NewDigest("example.com/app@sha256:" + strings.Repeat("ab", 32))
	require.NoError(t, err)
	ca := newSharedCA(t)
	good := ca.vsa(t, "release@example.com", d, "PASSED")
	evil := ca.vsa(t, "anyone@example.org", d, "PASSED")

	require.True(t, ca.trust("release@example.com").Vouches(good), "the pinned signer under the trusted CA vouches")
	require.False(t, ca.trust("release@example.com").Vouches(evil), "another identity the same CA issued to does not")

	for label, tr := range map[string]ReplaceTrust{
		"no pin":         ca.trust(),
		"wildcard":       ca.trust("*"),
		"wildcard mixed": ca.trust("*", "release@example.com"),
		"empty mixed":    ca.trust("", "release@example.com"),
	} {
		require.True(t, tr.Empty(), label)
		require.False(t, tr.Vouches(good), "%s: a root alone vouches for no one", label)
		require.False(t, tr.Vouches(evil), "%s: a root alone vouches for no one", label)
	}

	byURI := ca.trust()
	byURI.URIs = []string{(&url.URL{Scheme: "https", Host: "github.com", Path: "/acme/release"}).String()}
	require.False(t, byURI.Empty(), "a concrete URI pins a signer")
	require.False(t, byURI.Vouches(good), "a leaf without that URI does not vouch")
}

// Anyone who can get a certificate from the CA a --replace trusts, and write
// referrers, can attach a later PASSED. Signed by an identity the trust does
// not pin, it has no say in the order: the legitimate FAILED is written. A
// later VSA from the pinned signer still makes an older one stale, so the
// certificate survives the bundle round trip and the pin is what decides.
func TestAnUnpinnedSignerUnderTheTrustedCADoesNotMakeAReplaceStale(t *testing.T) {
	d := pushImage(t, true)
	ca := newSharedCA(t)
	reg := Registry{Trust: ca.trust("release@example.com")}

	mine := ca.vsa(t, "release@example.com", d, "FAILED")
	forged := ca.vsa(t, "anyone@example.org", d, "PASSED") // later, same CA and authority
	_, err := Attach(d, forged, false, Registry{})
	require.NoError(t, err)
	_, err = Attach(d, mine, true, reg)
	require.NoError(t, err, "the unpinned later PASSED does not make the pinned FAILED stale")
	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.Contains(t, got, mine, "the FAILED is attached, so Kyverno denies")

	older := ca.vsa(t, "release@example.com", d, "PASSED")
	newer := ca.vsa(t, "release@example.com", d, "FAILED")
	_, err = Attach(d, newer, true, reg)
	require.NoError(t, err)
	_, err = Attach(d, older, true, reg)
	require.ErrorIs(t, err, ErrStaleVerdict, "a later VSA from the pinned signer does order")
}

// The same for the cosign .att layout, which orders through the same trust.
func TestCosignAttUnpinnedSignerUnderTheTrustedCADoesNotMakeAReplaceStale(t *testing.T) {
	d := pushImage(t, false)
	ca := newSharedCA(t)
	mine := indented(t, ca.vsa(t, "release@example.com", d, "FAILED"))
	forged := indented(t, ca.vsa(t, "anyone@example.org", d, "PASSED"))
	_, err := AttachCosignAtt(d, forged, false, Registry{})
	require.NoError(t, err)
	_, err = AttachCosignAtt(d, mine, true, Registry{Trust: ca.trust("release@example.com")})
	require.NoError(t, err)
	layers, _ := cosignLayers(t, d)
	require.Equal(t, [][]byte{forged, mine}, layers, "the FAILED is written; the unpinned one is not ordered, so stays")
}

// With no trust, no attached VSA can make a --replace stale however it reads,
// so a listed referrer whose manifest 404s (an overlapping --replace deleted
// it between this one's listing and its fetch) is no reason to refuse. Before
// the fix the newest of overlapping runs was refused this way and its verdict
// never written (TestAttachReplaceOverlapNeverRemovesTheNewestVerdict).
func TestAnAbsentReferrerManifestDoesNotRefuseWithoutTrust(t *testing.T) {
	d := pushImage(t, true)
	s := newSigner(t)
	held := s.vsa(t, d, "FAILED")
	_, err := Attach(d, held, false, Registry{})
	require.NoError(t, err)
	l, _, err := listReferrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, l, 1)
	rt := blobGone{base: remote.DefaultTransport, suffix: "/manifests/" + l[0].Digest.String()}

	passed := s.vsa(t, d, "PASSED")
	_, err = Attach(d, passed, true, Registry{Transport: rt})
	require.NoError(t, err, "with no trust nothing it could read would refuse it, so neither does a 404")
	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.Contains(t, got, passed, "the PASSED is written")
}

// A listed referrer whose manifest 404s may be a newer FAILED the replica
// that answered has not caught up with. A verdict that may admit is not
// written beside it; a FAILED is, since refusing it could leave an older
// PASSED alone.
func TestAnAbsentReferrerManifestRefusesOnlyAVerdictThatMayAdmit(t *testing.T) {
	d := pushImage(t, true)
	s := newSigner(t)
	held := s.vsa(t, d, "FAILED")
	_, err := Attach(d, held, false, Registry{})
	require.NoError(t, err)
	l, _, err := listReferrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, l, 1)
	rt := blobGone{base: remote.DefaultTransport, suffix: "/manifests/" + l[0].Digest.String()}
	reg := Registry{Transport: rt, Trust: s.trust(t)}

	_, err = Attach(d, s.vsa(t, d, "PASSED"), true, reg)
	require.ErrorIs(t, err, ErrUnreadNewer)
	l, _, err = listReferrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, l, 1, "nothing was written")

	failed := s.vsa(t, d, "FAILED")
	_, err = Attach(d, failed, true, reg)
	require.NotErrorIs(t, err, ErrUnreadNewer, "a FAILED is not refused for an unread referrer")
	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.Contains(t, got, failed, "the FAILED is written")
}
