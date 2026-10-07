// jade:ring local

package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// release-self-host-minimal.yml bakes deploy/dist/self-host-minimal-policy-signer.json
// into the cilock it ships and verifies the release offline with it, exactly as
// the appliance does. It carried the same commonname "" + uris ["*"] signer,
// so it would refuse its own policy the way v4.6.1's appliance did. The helpers
// are the appliance test's.

var selfHostMinimalSigner = filepath.Join("..", "..", "..", "..", "deploy", "dist", "self-host-minimal-policy-signer.json")

func selfHostMinimalIdentity(ref string) releaseIdentity {
	return releaseIdentity{
		repo:     "https://github.com/testifysec/judge",
		workflow: ".github/workflows/release-self-host-minimal.yml",
		ref:      ref,
		issuer:   "https://token.actions.githubusercontent.com",
	}
}

func TestSelfHostMinimalSigner_AdmitsItsReleaseIdentity(t *testing.T) {
	for _, ref := range []string{"refs/tags/self-host-minimal-v2026.10.07", "refs/tags/self-host-minimal-v2026.05.27-rc5"} {
		t.Run(ref, func(t *testing.T) {
			err := verifyAsShippedCilock(t, selfHostMinimalSigner, selfHostMinimalIdentity(ref))
			require.False(t, signerIdentityRefused(err),
				"the self-host-minimal release's own signature was refused by its own cilock: %v", err)
			require.EqualError(t, err, "failed to verify policy: policy verification failed",
				"verify must get past the policy signature and fail only on the absent evidence")
		})
	}
}

func TestSelfHostMinimalSigner_RefusesEveryOtherIdentity(t *testing.T) {
	ga := selfHostMinimalIdentity("refs/tags/self-host-minimal-v2026.10.07")
	cases := map[string]releaseIdentity{
		"the appliance release":    gaReleaseIdentity("refs/tags/v4.6.1"),
		"another workflow":         {repo: ga.repo, workflow: ".github/workflows/release-other.yml", ref: ga.ref, issuer: ga.issuer},
		"the workflow on a branch": {repo: ga.repo, workflow: ga.workflow, ref: "refs/heads/main", issuer: ga.issuer},
		"the workflow on a v tag":  {repo: ga.repo, workflow: ga.workflow, ref: "refs/tags/v4.6.1", issuer: ga.issuer},
		"a fork":                   {repo: "https://github.com/attacker/judge", workflow: ga.workflow, ref: ga.ref, issuer: ga.issuer},
		"another OIDC issuer":      {repo: ga.repo, workflow: ga.workflow, ref: ga.ref, issuer: "https://gitlab.com"},
	}
	for name, id := range cases {
		t.Run(name, func(t *testing.T) {
			err := verifyAsShippedCilock(t, selfHostMinimalSigner, id)
			require.True(t, signerIdentityRefused(err),
				"a policy signed by %s (%s) was not refused at the signer check: %v", id.workflowURI(), id.issuer, err)
		})
	}
}

func TestSelfHostMinimalSigner_PinsTheURIDimension(t *testing.T) {
	_, _, rootPEM := trustTestCert(t, "root", nil, nil)
	cc := readPolicySigner(t, selfHostMinimalSigner, rootPEM, rootPEM).PolicySigners[0].CertConstraint
	require.NotEmpty(t, cc.URIs)
	const workflow = "https://github.com/testifysec/judge/.github/workflows/release-self-host-minimal.yml@"
	for _, u := range cc.URIs {
		require.True(t, strings.HasPrefix(u, workflow), "policy signer uri %q does not name the release workflow", u)
	}
}
