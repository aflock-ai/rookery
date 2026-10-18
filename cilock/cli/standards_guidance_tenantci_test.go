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
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/sigstore/fulcio/pkg/certificate"
)

const jenkinsJobURL = "http://adb2-jenkins:8080/job/hello/"

// jenkinsLeaf is the certificate of Adobe demo build #1 (#13120): issued
// by ca for a tenant-registered Jenkins issuer, the job URL as its only SAN,
// no email (judge-api/pkg/fulcioca/tenant_ci_issuer.go, #12964).
func jenkinsLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	exts, err := certificate.Extensions{
		Issuer: "https://adb2-jenkins/oidc", BuildSignerURI: jenkinsJobURL, RunInvocationURI: jenkinsJobURL + "1/",
	}.Render()
	if err != nil {
		t.Fatal(err)
	}
	san, _ := url.Parse(jenkinsJobURL)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(12), NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), ExtraExtensions: exts, URIs: []*url.URL{san},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	if ca == nil {
		ca, caKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestJenkinsIdentityIsNotAnUnidentifiedSigner pins #13120 on both the run
// summary and verify with no pinned platform anchor: the ceiling stays at L1 /
// ALPS-0, but the signer is named a CI workflow identity and nobody is told
// to go get one. With the anchor it reaches ALPS-1 (TestALPS1FromPinnedAnchor).
func TestJenkinsIdentityIsNotAnUnidentifiedSigner(t *testing.T) {
	ca, caKey := testCA(t)
	leaf := jenkinsLeaf(t, ca, caKey)
	jenkinsEnv := map[string]string{"JENKINS_URL": "http://adb2-jenkins:8080/", "BUILD_URL": jenkinsJobURL + "1/"}

	so, ao := runObservations(&options.RunSummary{Signer: "fulcio", Attestors: slsaRan}, collectionResult(leaf, true), false, envOf(jenkinsEnv), noAnchor)
	run := standards.ComputeSplit(so, ao, standards.ScopeRun, standards.AudienceHuman)

	vs, va, ok := verifyObservations(map[string]policy.StepResult{
		"build": {Passed: []policy.PassedCollection{passed(t, leaf, true, "https://slsa.dev/provenance/v1")}},
	}, nil)
	if !ok {
		t.Fatal("no observations from a passed collection")
	}
	verify := standards.ComputeSplit(vs, va, standards.ScopeVerify, standards.AudienceHuman)

	for name, g := range map[string]*standards.Guidance{"run": run, "verify": verify} {
		if g.SLSABuild.Ceiling != "L1" || g.ALPS.Ceiling != "ALPS-0" {
			t.Errorf("%s: ceilings %s/%s, want L1/ALPS-0", name, g.SLSABuild.Ceiling, g.ALPS.Ceiling)
		}
		var b bytes.Buffer
		g.WriteHuman(&b, "")
		out := b.String()
		if strings.Contains(out, "unidentified signer") {
			t.Errorf("%s: summary calls the Jenkins identity an unidentified signer:\n%s", name, out)
		}
		if !strings.Contains(g.ALPS.Basis, "a CI workflow identity") {
			t.Errorf("%s: ALPS basis %q does not name a CI workflow identity", name, g.ALPS.Basis)
		}
		if strings.Contains(out, "Other CI has no platform-issued identity") {
			t.Errorf("%s: summary tells a Jenkins identity signer that Jenkins has no identity:\n%s", name, out)
		}
	}
}

// TestRunEnvNeverLiftsANonGitHubLeaf: the GitHub job environment stands in
// for the runner only for a GitHub workflow leaf that lacks the
// runner-environment extension. A runner operator sets those variables, so a
// Jenkins identity, or another provider's leaf, run on a box that claims to be
// a GitHub-hosted runner stays at L1.
func TestRunEnvNeverLiftsANonGitHubLeaf(t *testing.T) {
	spoofed := envOf(map[string]string{"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"})
	leaves := map[string]*x509.Certificate{
		"jenkins tenant issuer":           jenkinsLeaf(t, nil, nil),
		"gitlab.com, no runner extension": fulcioLeaf(t, certificate.Extensions{Issuer: "https://gitlab.com"}),
		"circleci, no runner extension":   fulcioLeaf(t, certificate.Extensions{Issuer: "https://oidc.circleci.com/org/x"}),
	}
	for name, leaf := range leaves {
		t.Run(name, func(t *testing.T) {
			so, ao := runObservations(&options.RunSummary{Signer: "fulcio", WorkflowIdentity: true, Attestors: slsaRan},
				collectionResult(leaf, true), false, spoofed, noAnchor)
			if so.HostedRunner {
				t.Fatal("the GitHub job environment marked a non-GitHub leaf's runner as hosted")
			}
			g := standards.ComputeSplit(so, ao, standards.ScopeRun, standards.AudienceHuman)
			if g.SLSABuild.Ceiling != "L1" || g.ALPS.Ceiling != "ALPS-0" {
				t.Fatalf("ceilings %s/%s, want L1/ALPS-0", g.SLSABuild.Ceiling, g.ALPS.Ceiling)
			}
		})
	}
}
