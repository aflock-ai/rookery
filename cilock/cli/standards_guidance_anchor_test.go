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

package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/sigstore/fulcio/pkg/certificate"
)

// certUnder issues a certificate from parent. ca makes it an intermediate CA;
// otherwise it is a code-signing leaf carrying ext, emails and uris.
func certUnder(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, ca bool, ext certificate.Extensions, emails []string, uris ...string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), EmailAddresses: emails}
	if ca {
		tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign
		// A name of its own, so subject != issuer and it reads as an
		// intermediate, never as a self-signed root.
		tmpl.Subject = pkix.Name{CommonName: "intermediate"}
	} else {
		exts, rerr := ext.Render()
		if rerr != nil {
			t.Fatal(rerr)
		}
		tmpl.ExtraExtensions = exts
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
		for _, u := range uris {
			p, perr := url.Parse(u)
			if perr != nil {
				t.Fatal(perr)
			}
			tmpl.URIs = append(tmpl.URIs, p)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

// passedVia is passed() with the intermediates the signature was verified with.
func passedVia(t *testing.T, cert *x509.Certificate, intermediates []*x509.Certificate, timestamped bool) policy.PassedCollection {
	t.Helper()
	v, err := cryptoutil.NewX509Verifier(cert, intermediates, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	cvr := source.CollectionVerificationResult{}
	cvr.ValidFunctionaries = []cryptoutil.Verifier{v}
	if timestamped {
		kid, kerr := v.KeyID()
		if kerr != nil {
			t.Fatal(kerr)
		}
		cvr.VerifiedTimestampsByKeyID = map[string][]time.Time{kid: {time.Now()}}
	}
	return policy.PassedCollection{Collection: cvr}
}

// TestALPS1FromPinnedAnchor is AlpsCeiling.alps1 (formal/alps-ceiling) on the
// verify side: ALPS-1 exactly when ONE signature names a non-human principal,
// its own leaf chains to the pinned platform anchor, and a verified timestamp
// covers its own key. A tenant-registered Jenkins job counts like any other CI
// workflow (#13120, docs/design/planned/jenkins-identity-alps-and-rotate.md).
func TestALPS1FromPinnedAnchor(t *testing.T) {
	platformCA, platformKey := testCA(t)
	publicCA, publicKey := testCA(t)
	anchor := []*x509.Certificate{platformCA}
	jenkinsExt := certificate.Extensions{Issuer: "https://adb2-jenkins/oidc", BuildSignerURI: jenkinsJobURL, RunInvocationURI: jenkinsJobURL + "1/"}
	ghExt := certificate.Extensions{Issuer: standards.GitHubActionsIssuer, RunnerEnvironment: "github-hosted"}

	jenkins, _ := certUnder(t, platformCA, platformKey, false, jenkinsExt, nil, jenkinsJobURL)
	gh, _ := certUnder(t, platformCA, platformKey, false, ghExt, nil)
	agent, _ := certUnder(t, platformCA, platformKey, false, certificate.Extensions{Issuer: "https://platform.example/fulcio/oidc/agent"}, nil, "spiffe://platform.example/tenant/t/agent/a")
	human, _ := certUnder(t, platformCA, platformKey, false, certificate.Extensions{Issuer: "https://platform.example/fulcio/oidc"}, []string{"dev@example.com"})
	jenkinsPublic, _ := certUnder(t, publicCA, publicKey, false, jenkinsExt, nil, jenkinsJobURL)
	inter, interKey := certUnder(t, platformCA, platformKey, true, certificate.Extensions{}, nil)
	jenkinsViaInter, _ := certUnder(t, inter, interKey, false, jenkinsExt, nil, jenkinsJobURL)

	one := func(pc policy.PassedCollection) map[string]policy.StepResult {
		return map[string]policy.StepResult{"build": {Passed: []policy.PassedCollection{pc}}}
	}
	cases := []struct {
		name    string
		results map[string]policy.StepResult
		anchor  []*x509.Certificate
		want    string
	}{
		{"jenkins job under the anchor, timestamped", one(passedVia(t, jenkins, nil, true)), anchor, "ALPS-1"},
		{"github workflow under the anchor, timestamped", one(passedVia(t, gh, nil, true)), anchor, "ALPS-1"},
		{"enrolled agent under the anchor, timestamped", one(passedVia(t, agent, nil, true)), anchor, "ALPS-1"},
		{"jenkins job through an intermediate, timestamped", one(passedVia(t, jenkinsViaInter, []*x509.Certificate{inter}, true)), anchor, "ALPS-1"},
		{"jenkins job under the anchor, no timestamp", one(passedVia(t, jenkins, nil, false)), anchor, "ALPS-0"},
		{"jenkins job under another root", one(passedVia(t, jenkinsPublic, nil, true)), anchor, "ALPS-0"},
		{"a person under the anchor", one(passedVia(t, human, nil, true)), anchor, "ALPS-0"},
		{"a key, timestamped", one(passed(t, nil, true)), anchor, "ALPS-0"},
		{"no anchor", one(passedVia(t, jenkins, nil, true)), nil, "ALPS-0"},
		{"anchor is another root", one(passedVia(t, jenkins, nil, true)), []*x509.Certificate{publicCA}, "ALPS-0"},
		{"the intermediate alone is not an anchor", one(passedVia(t, jenkinsViaInter, []*x509.Certificate{inter}, true)),
			platformAnchorRoots(pemOf(inter)), "ALPS-0"},
		// The timestamp covers the key's signature only; the anchored Jenkins
		// signature beside it has none of its own.
		{"timestamp on another signer", one(twoSigners(t, jenkins)), anchor, "ALPS-0"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, ao, ok := verifyObservations(c.results, c.anchor)
			if !ok {
				t.Fatal("no observations from a passed collection")
			}
			g := standards.ComputeSplit(ao, ao, standards.ScopeVerify, standards.AudienceHuman)
			if g.ALPS.Ceiling != c.want {
				t.Fatalf("ALPS ceiling %s, want %s (basis %q)", g.ALPS.Ceiling, c.want, g.ALPS.Basis)
			}
			if c.want == "ALPS-1" && !strings.Contains(g.ALPS.Basis, "chains to the pinned platform root") {
				t.Fatalf("ALPS-1 basis %q does not say the leaf chains to the pinned platform root", g.ALPS.Basis)
			}
		})
	}
}

// TestPlatformAnchorRootsKeepsOnlySelfSignedRoots: an intermediate, an empty
// bundle and unparseable bytes are never an anchor.
func TestPlatformAnchorRootsKeepsOnlySelfSignedRoots(t *testing.T) {
	root, rootKey := testCA(t)
	inter, _ := certUnder(t, root, rootKey, true, certificate.Extensions{}, nil)
	if got := platformAnchorRoots(pemOf(inter, root)); len(got) != 1 || !got[0].Equal(root) {
		t.Fatalf("roots %v, want only the self-signed root", got)
	}
	notAnchors := map[string][]byte{
		"empty":             nil,
		"intermediate only": pemOf(inter),
		"garbage":           []byte("-----BEGIN CERTIFICATE-----\nMIIX\n-----END CERTIFICATE-----\n"),
	}
	for name, b := range notAnchors {
		if got := platformAnchorRoots(b); len(got) != 0 {
			t.Errorf("%s: %d anchor roots, want none", name, len(got))
		}
	}
}
