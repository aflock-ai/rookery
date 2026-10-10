// jade:ring local

package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// .github/workflows/release.yml bakes deploy/cilock/release-policy-signer.json
// into every cilock it builds, so `cilock verify` trusts the platform-signed
// release policy with no --policy-* flags. It carried the commonname "" +
// uris ["*"] signer that made testifysec/judge's v4.6.1 appliance refuse its
// own policy: a Fulcio GitHub Actions leaf has no CommonName, and policysig
// relaxes the empty CN constraint only when a URI or email list pins identity.

var rookeryReleaseSigner = filepath.Join("..", "..", "deploy", "cilock", "release-policy-signer.json")

func rookeryReleaseIdentity(ref string) releaseIdentity {
	return releaseIdentity{
		repo:     "https://github.com/aflock-ai/rookery",
		repoID:   "1155066111", // gh api repos/aflock-ai/rookery --jq .id
		workflow: ".github/workflows/release.yml",
		ref:      ref,
		issuer:   "https://token.actions.githubusercontent.com",
	}
}

func TestRookeryReleaseSigner_AdmitsItsReleaseIdentity(t *testing.T) {
	for _, ref := range []string{"refs/tags/v1.0.0", "refs/tags/v1.0.0-rc1", "refs/tags/v4.6.2"} {
		t.Run(ref, func(t *testing.T) {
			err := verifyAsShippedCilock(t, rookeryReleaseSigner, rookeryReleaseIdentity(ref))
			require.False(t, signerIdentityRefused(err),
				"the rookery release's own signature was refused by the cilock it ships: %v", err)
			require.EqualError(t, err, "failed to verify policy: policy verification failed",
				"verify must get past the policy signature and fail only on the absent evidence")
		})
	}
}

func TestRookeryReleaseSigner_RefusesEveryOtherIdentity(t *testing.T) {
	ga := rookeryReleaseIdentity("refs/tags/v1.0.0")
	cases := map[string]releaseIdentity{
		"another workflow":    {repo: ga.repo, repoID: ga.repoID, workflow: ".github/workflows/release-other.yml", ref: ga.ref, issuer: ga.issuer},
		"a branch":            {repo: ga.repo, repoID: ga.repoID, workflow: ga.workflow, ref: "refs/heads/main", issuer: ga.issuer},
		"a non-v tag":         {repo: ga.repo, repoID: ga.repoID, workflow: ga.workflow, ref: "refs/tags/nightly", issuer: ga.issuer},
		"a fork":              {repo: "https://github.com/attacker/rookery", repoID: "999999999", workflow: ga.workflow, ref: ga.ref, issuer: ga.issuer},
		"another OIDC issuer": {repo: ga.repo, repoID: ga.repoID, workflow: ga.workflow, ref: ga.ref, issuer: "https://gitlab.com"},
		// #11829: the repository deleted and recreated under the same
		// owner/name keeps the URI and the workflow path but gets a new id.
		"a recreated repository": {repo: ga.repo, repoID: "1155066112", workflow: ga.workflow, ref: ga.ref, issuer: ga.issuer},
		// A leaf with no repository id at all must not pass the pin either.
		"no repository id": {repo: ga.repo, workflow: ga.workflow, ref: ga.ref, issuer: ga.issuer},
	}
	for name, id := range cases {
		t.Run(name, func(t *testing.T) {
			err := verifyAsShippedCilock(t, rookeryReleaseSigner, id)
			require.True(t, signerIdentityRefused(err),
				"a policy signed by %s (%s) was not refused at the signer check: %v", id.workflowURI(), id.issuer, err)
		})
	}
}

func TestRookeryReleaseSigner_PinsTheURIDimension(t *testing.T) {
	_, _, rootPEM := trustTestCert(t, "root", nil, nil)
	cc := readPolicySigner(t, rookeryReleaseSigner, rootPEM, rootPEM).PolicySigners[0].CertConstraint
	require.NotEmpty(t, cc.URIs)
	const workflow = "https://github.com/aflock-ai/rookery/.github/workflows/release.yml@"
	for _, u := range cc.URIs {
		require.True(t, strings.HasPrefix(u, workflow), "policy signer uri %q does not name the release workflow", u)
	}
}
