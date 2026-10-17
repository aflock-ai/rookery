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

package standards

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/fulcio/pkg/certificate"
)

const (
	jenkinsIssuer = "https://adb2-jenkins/oidc"
	jenkinsJob    = "http://adb2-jenkins:8080/job/hello/"
	jenkinsBuild  = "http://adb2-jenkins:8080/job/hello/1/"
)

// tenantLeaf mints a leaf with the given Fulcio extensions, URI SANs and
// email SANs. Only the certificate's contents are read by the classifier.
func tenantLeaf(t *testing.T, ext certificate.Extensions, uris []string, emails []string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	exts, err := ext.Render()
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: exts, EmailAddresses: emails,
	}
	for _, u := range uris {
		p, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = append(tmpl.URIs, p)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// jenkinsExt is exactly what the platform Fulcio stamps for a
// tenant-registered Jenkins job (judge-api/pkg/fulcioca/tenant_ci_issuer.go,
// #12964): issuer, Build Signer URI = job URL, Run Invocation URI = build URL.
func jenkinsExt() certificate.Extensions {
	return certificate.Extensions{Issuer: jenkinsIssuer, BuildSignerURI: jenkinsJob, RunInvocationURI: jenkinsBuild}
}

// TestLeafTenantCIIssuerNamesAWorkflow pins #13120: the certificate of a
// build signed with a tenant-registered Jenkins identity names a CI workflow,
// not an unidentified signer.
func TestLeafTenantCIIssuerNamesAWorkflow(t *testing.T) {
	l := LeafFromCertificate(tenantLeaf(t, jenkinsExt(), []string{jenkinsJob}, nil))
	if l.Principal != PrincipalWorkflow {
		t.Fatalf("principal %q, want %q", l.Principal, PrincipalWorkflow)
	}
	// It is no recognized SaaS platform: no platform-specific step or limit
	// may be selected from it.
	if l.CI != "" {
		t.Fatalf("CI %q, want none", l.CI)
	}
}

// TestLeafTenantCIShapeIsExact enumerates what a certificate holder controls
// (with any CA, not only the platform's) and requires every shape other than
// the one the platform Fulcio stamps for a tenant CI issuer to stay where it
// was before #13120: unidentified, or human when it carries an email.
func TestLeafTenantCIShapeIsExact(t *testing.T) {
	with := func(f func(*certificate.Extensions)) certificate.Extensions {
		e := jenkinsExt()
		f(&e)
		return e
	}
	cases := []struct {
		name   string
		ext    certificate.Extensions
		uris   []string
		emails []string
		want   string
	}{
		{"no build signer uri", with(func(e *certificate.Extensions) { e.BuildSignerURI = "" }), []string{jenkinsJob}, nil, PrincipalUnknown},
		{"no run invocation uri", with(func(e *certificate.Extensions) { e.RunInvocationURI = "" }), []string{jenkinsJob}, nil, PrincipalUnknown},
		{"http issuer", with(func(e *certificate.Extensions) { e.Issuer = "http://adb2-jenkins/oidc" }), []string{jenkinsJob}, nil, PrincipalUnknown},
		{"no uri san", jenkinsExt(), nil, nil, PrincipalUnknown},
		{"uri san is another job", jenkinsExt(), []string{"http://adb2-jenkins:8080/job/other/"}, nil, PrincipalUnknown},
		{"two uri sans", jenkinsExt(), []string{jenkinsJob, "http://adb2-jenkins:8080/job/other/"}, nil, PrincipalUnknown},
		{"job url without trailing slash", with(func(e *certificate.Extensions) {
			e.BuildSignerURI = strings.TrimSuffix(jenkinsJob, "/")
		}), []string{strings.TrimSuffix(jenkinsJob, "/")}, nil, PrincipalUnknown},
		{"job url not http", with(func(e *certificate.Extensions) {
			e.BuildSignerURI = "urn:job:hello/"
			e.RunInvocationURI = "urn:job:hello/1/"
		}), []string{"urn:job:hello/"}, nil, PrincipalUnknown},
		{"build url under another job", with(func(e *certificate.Extensions) {
			e.RunInvocationURI = "http://adb2-jenkins:8080/job/other/1/"
		}), []string{jenkinsJob}, nil, PrincipalUnknown},
		{"build url not a build number", with(func(e *certificate.Extensions) {
			e.RunInvocationURI = jenkinsJob + "lastBuild/"
		}), []string{jenkinsJob}, nil, PrincipalUnknown},
		{"build url is the job", with(func(e *certificate.Extensions) { e.RunInvocationURI = jenkinsJob }), []string{jenkinsJob}, nil, PrincipalUnknown},
		// A runner-environment would let the leaf reach a hosted-runner SLSA
		// ceiling as a workflow; the platform never stamps one for a tenant
		// issuer, so a leaf carrying it is not this shape.
		{"carries a hosted runner environment", with(func(e *certificate.Extensions) { e.RunnerEnvironment = RunnerGitHubHosted }), []string{jenkinsJob}, nil, PrincipalUnknown},
		{"carries an email", jenkinsExt(), []string{jenkinsJob}, []string{"cole@example.com"}, PrincipalHuman},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := LeafFromCertificate(tenantLeaf(t, c.ext, c.uris, c.emails))
			if l.Principal != c.want {
				t.Fatalf("principal %q, want %q", l.Principal, c.want)
			}
		})
	}
}

// TestTenantCIGuidanceRaisesNoCeiling: naming the Jenkins signer changes the
// words, never a level. principalIssued stays false for every signer, so the
// ALPS ceiling is ALPS-0 as before, and without a provider-hosted runner the
// SLSA ceiling is what an unidentified signer already got.
func TestTenantCIGuidanceRaisesNoCeiling(t *testing.T) {
	l := LeafFromCertificate(tenantLeaf(t, jenkinsExt(), []string{jenkinsJob}, nil))
	named := Observations{Signed: true, Provenance: true, Timestamped: true, Principal: l.Principal, CI: true, CIPlatform: l.CI}
	unnamed := named
	unnamed.Principal = PrincipalUnknown
	gn, gu := Compute(named, ScopeRun, AudienceHuman), Compute(unnamed, ScopeRun, AudienceHuman)
	if gn.SLSABuild.Ceiling != gu.SLSABuild.Ceiling || gn.ALPS.Ceiling != gu.ALPS.Ceiling {
		t.Fatalf("ceilings %s/%s, unidentified signer had %s/%s",
			gn.SLSABuild.Ceiling, gn.ALPS.Ceiling, gu.SLSABuild.Ceiling, gu.ALPS.Ceiling)
	}
	if gn.ALPS.Ceiling != "ALPS-0" {
		t.Fatalf("ALPS ceiling %s, want ALPS-0", gn.ALPS.Ceiling)
	}
	if strings.Contains(gn.ALPS.Basis, "unidentified signer") {
		t.Fatalf("basis still says unidentified signer: %q", gn.ALPS.Basis)
	}
	cats, err := Catalogs()
	if err != nil {
		t.Fatal(err)
	}
	issuance := map[string]bool{}
	for _, s := range cats[StandardALPS].Steps {
		if s.Closes == ObsPrincipalIssued {
			issuance[s.ID] = true
		}
	}
	for _, s := range gn.NextSteps {
		if issuance[s.ID] {
			t.Fatalf("step %s tells a workload-identity signer to sign with a workload identity", s.ID)
		}
	}
}

// TestWorkflowIdentityGuidanceNamesJenkins (#13120): a CI run with no platform
// identity is told how Jenkins gets one (the controller's issuer is registered
// with the platform, the job passes its token with --signer-fulcio-token).
// Every signer class that is not a CI workflow still gets the step, and a
// certificate shaped unlike the registered-issuer one stays unidentified, so
// the guidance cannot be reached by dressing up a leaf.
func TestWorkflowIdentityGuidanceNamesJenkins(t *testing.T) {
	for name, ext := range map[string]certificate.Extensions{
		"http issuer": {Issuer: "http://jenkins/oidc", BuildSignerURI: jenkinsJob},
	} {
		l := LeafFromCertificate(tenantLeaf(t, ext, []string{jenkinsJob}, nil))
		if l.Principal != PrincipalUnknown {
			t.Errorf("%s: principal %v, want unidentified", name, l.Principal)
		}
	}
	for _, p := range []string{PrincipalUnknown, PrincipalKey} {
		o := Observations{Signed: true, Provenance: true, Timestamped: true, Principal: p, CI: true}
		for _, aud := range []string{AudienceHuman, AudienceAgent} {
			g := Compute(o, ScopeRun, aud)
			found := false
			for _, s := range g.NextSteps {
				if s.ID != "alps-workflow-identity" {
					continue
				}
				found = true
				if aud == AudienceHuman && (!strings.Contains(s.Action, "Jenkins") || !strings.Contains(s.Action, "--signer-fulcio-token")) {
					t.Errorf("principal %v: action does not name the Jenkins route: %q", p, s.Action)
				}
			}
			if !found {
				t.Errorf("principal %v/%s: workflow-identity step missing", p, aud)
			}
		}
	}
}
