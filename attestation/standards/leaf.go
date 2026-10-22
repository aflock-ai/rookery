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
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"strings"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/sigstore/fulcio/pkg/certificate"
)

// GitHubActionsIssuer is the OIDC issuer of GitHub Actions workflow tokens.
const GitHubActionsIssuer = "https://token.actions.githubusercontent.com"

// RunnerGitHubHosted is the Fulcio runner-environment value for a
// GitHub-hosted runner.
const RunnerGitHubHosted = "github-hosted"

// providerHostedRunners are the Fulcio runner-environment values that name a
// runner the CI provider operates (sigstore/fulcio config/identity/config.yaml:
// GitHub, GitLab and Buildkite fill runner_environment; CircleCI and
// Kubernetes report no hosted signal).
var providerHostedRunners = map[string]bool{
	RunnerGitHubHosted: true,
	"gitlab-hosted":    true,
	"buildkite-hosted": true,
}

// IsProviderHostedRunner reports whether a Fulcio runner-environment value
// names a provider-operated runner.
func IsProviderHostedRunner(env string) bool { return providerHostedRunners[env] }

// Leaf is what a signing certificate says about who signed and where.
type Leaf struct {
	Issuer            string
	BuildSignerURI    string
	RunnerEnvironment string
	Principal         string
	// CI is the CI platform the issuer names, or "" when it names none.
	CI string
}

// CIFromIssuer maps a workload OIDC issuer onto a CI platform. Only the SaaS
// issuers are recognized for GitLab (gitlab.com); a self-managed GitLab has
// its own issuer and no Fulcio mapping. Unknown issuers return "".
func CIFromIssuer(iss string) string {
	switch {
	case iss == GitHubActionsIssuer:
		return CIGitHub
	case iss == "https://gitlab.com":
		return CIGitLab
	case iss == "https://agent.buildkite.com":
		return CIBuildkite
	case iss == "https://oidc.circleci.com" || strings.HasPrefix(iss, "https://oidc.circleci.com/org/"):
		return CICircleCI
	case strings.HasPrefix(iss, "https://container.googleapis.com/v1/projects/"),
		strings.HasPrefix(iss, "https://oidc.eks.") && strings.Contains(iss, ".amazonaws.com/id/"),
		strings.HasPrefix(iss, "https://oidc.prod-aks.azure.com/"),
		strings.Contains(iss, ".oic.prod-aks.azure.com/"):
		return CIKubernetes
	}
	return ""
}

// LeafFromCertificate reads the Fulcio extensions and SANs of a signing leaf.
// A certificate without a SPIFFE URI, a workflow issuer, the tenant CI issuer
// shape or an email is PrincipalUnknown: it is never promoted to an issued
// principal.
func LeafFromCertificate(c *x509.Certificate) Leaf {
	var l Leaf
	if c == nil {
		return l
	}
	exts, err := certificate.ParseExtensions(c.Extensions)
	if err == nil {
		l.Issuer = exts.Issuer
		l.BuildSignerURI = exts.BuildSignerURI
		l.RunnerEnvironment = exts.RunnerEnvironment
	}
	l.CI = CIFromIssuer(l.Issuer)
	switch {
	case hasSPIFFE(c):
		l.Principal = spiffePrincipal(c)
	case l.CI != "", isTenantCIJob(c, l, exts.RunInvocationURI):
		l.Principal = PrincipalWorkflow
	case len(c.EmailAddresses) > 0:
		l.Principal = PrincipalHuman
	}
	return l
}

// LeafFromPEM parses the first certificate in a PEM block. Bad input is an
// empty Leaf, which observes nothing.
func LeafFromPEM(raw []byte) (Leaf, bool) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return Leaf{}, false
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return Leaf{}, false
	}
	return LeafFromCertificate(c), true
}

// isTenantCIJob reports whether a leaf has exactly the shape the platform
// Fulcio issues for a tenant-registered CI issuer (Jenkins today,
// judge-api/pkg/fulcioca/tenant_ci_issuer.go): an https issuer, the job URL
// as the only SAN and as the Build Signer URI, a Run Invocation URI that is a
// numbered build of that job, no email and no runner environment.
//
// The shape names a CI workflow; it does not prove the platform issued the
// leaf or that a tenant registered the issuer. Neither do the SaaS issuers
// above: principalIssued also needs the leaf to chain to the pinned platform
// anchor (Observations.ChainsToPlatformAnchor), which only cilock verify
// checks. Only the platform Fulcio issues this shape for a registered issuer,
// so under that anchor it counts toward ALPS 1 like any other CI workflow
// (docs/design/planned/jenkins-identity-alps-and-rotate.md, A-1). Because the
// platform never stamps a runner environment here, the leaf can never reach a
// hosted-runner SLSA ceiling as a workflow.
func isTenantCIJob(c *x509.Certificate, l Leaf, runInvocationURI string) bool {
	if len(c.EmailAddresses) > 0 || l.RunnerEnvironment != "" || len(c.URIs) != 1 {
		return false
	}
	job := l.BuildSignerURI
	return isURL(l.Issuer, "https") && c.URIs[0].String() == job && strings.HasSuffix(job, "/") &&
		isURL(job, "https", "http") && isBuildOf(runInvocationURI, job)
}

// isURL reports whether s parses as an absolute URL with a host and one of
// the given schemes.
func isURL(s string, schemes ...string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	for _, sc := range schemes {
		if u.Scheme == sc {
			return true
		}
	}
	return false
}

// isBuildOf reports whether build is job followed by a build number and "/".
func isBuildOf(build, job string) bool {
	n, ok := strings.CutPrefix(build, job)
	if !ok {
		return false
	}
	n, ok = strings.CutSuffix(n, "/")
	if !ok || n == "" {
		return false
	}
	for _, r := range n {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// spiffePrincipal classifies a leaf that carries a SPIFFE URI. A node ID
// (nodeevidence.ParseNodeSPIFFEID, exact) is PrincipalNode: an observer
// that never issues a collection. Anything that only LOOKS like a node (a
// node segment under any percent-decoding, case or dot-segment trick, or a
// second SAN beside it) is PrincipalUnknown: it must never fall through to
// PrincipalAgent and so count toward ALPS 1 (alps2-node-spiffe.md 3.4).
// Every other SPIFFE leaf keeps PrincipalAgent.
func spiffePrincipal(c *x509.Certificate) string {
	nodeish := false
	for _, u := range c.URIs {
		if u == nil {
			continue
		}
		// A URI outside the SPIFFE-ID grammar (§2.2: [A-Za-z0-9._-] segments,
		// none empty or dot, no trailing slash, no percent-encoding) is not a
		// SPIFFE ID at all. Encoding, dot segments, doubled slashes and
		// lookalike characters are the tools every disguise of a node prefix
		// uses, so such a leaf names no principal this code will promote,
		// whatever it resolves to (#14691 rounds 1 and 2).
		if u.Scheme == "spiffe" && !nodeevidence.ValidSPIFFEID(u) {
			return PrincipalUnknown
		}
		if nodeevidence.LooksLikeNode(u) {
			nodeish = true
		}
	}
	if !nodeish {
		return PrincipalAgent
	}
	if len(c.URIs) == 1 && len(c.EmailAddresses) == 0 {
		if _, _, _, ok := nodeevidence.ParseNodeSPIFFEID(c.URIs[0].String()); ok {
			return PrincipalNode
		}
	}
	return PrincipalUnknown
}

func hasSPIFFE(c *x509.Certificate) bool {
	for _, u := range c.URIs {
		if u != nil && u.Scheme == "spiffe" {
			return true
		}
	}
	return false
}

// IsTrustedBuilder reports whether the leaf's Build Signer URI names a
// builder identity from the catalog (the isolated provenance workflow). The
// match is a prefix on the full `<workflow path>@` so a sibling workflow in
// the same repository, or a lookalike path, never matches.
func (l Leaf) IsTrustedBuilder() bool {
	if l.BuildSignerURI == "" {
		return false
	}
	cats, err := Catalogs()
	if err != nil {
		return false
	}
	for _, c := range cats {
		for _, s := range c.Steps {
			if s.BuilderIdentity != "" && strings.HasPrefix(l.BuildSignerURI, s.BuilderIdentity) {
				return true
			}
		}
	}
	return false
}
