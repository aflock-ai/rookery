// jade:ring local

package cli

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/stretchr/testify/require"
)

// signStepUntrackedMaterials are the sign step materials no build artifact
// covers since the sign job walks its isolated workingdir (--capture-mode
// walk): the unsigned binary under its workingdir-relative name, beside the
// --attestor-material-bind entry at the build path (verified against the
// v4.6.2 darwin-arm64 evidence, docs/design/planned/release-sign-step-verify.md).
var signStepUntrackedMaterials = []string{"cilock", "cilock.exe", "jctl"}

// signStepTraceMaterialsV450 are trace-mode reads from the real v4.5.0 linux
// cosign sign runs (release-fanout run 35883585020). Walk capture no longer
// records them, so the policy must not admit them either.
var signStepTraceMaterialsV450 = []string{
	"/etc/ssl/certs/.ca-certificates.crt.sha256",
	"/etc/ssl/certs/ca-certificates.crt",
	"/root/.local/bin/cosign",
	"/root/.sigstore/root/tuf-repo-cdn.sigstore.dev/root.json",
	"/root/.sigstore/root/tuf-repo-cdn.sigstore.dev/tuf_tmp942808392",
	"/usr/lib/libcrypto.so.3",
}

// TestSignedBinaryPolicyPassesStrictAllowedUntracked keeps the shipped (if
// dormant) signed-binary release policy green under strict allowedUntracked:
// it validates under the enforced hardening set, its sign step admits every
// material the real v4.5.0 sign runs consumed that build did not produce,
// and it still refuses anything that should need chain of custody.
func TestSignedBinaryPolicyPassesStrictAllowedUntracked(t *testing.T) {
	prev := policy.Hardening()
	t.Cleanup(func() { policy.SetHardening(prev) })
	policy.SetHardening(policy.EnforcedHardening())
	require.True(t, policy.Hardening().EnforceAllowedUntracked)

	p := readReleaseInventoryPolicy(t, "release-policy-signed-binary.json")
	require.NoError(t, p.Validate(), "the policy must load under the enforced hardening set")

	sign, ok := p.Steps["sign"]
	require.True(t, ok)
	require.Equal(t, []string{"build"}, sign.ArtifactsFrom)

	for _, m := range signStepUntrackedMaterials {
		ok, err := sign.AllowsUntracked(m)
		require.NoError(t, err)
		require.True(t, ok, "walked sign material %q must be allow-listed", m)
	}
	for _, m := range signStepTraceMaterialsV450 {
		ok, err := sign.AllowsUntracked(m)
		require.NoError(t, err)
		require.False(t, ok, "trace-mode material %q is no longer a sign material and must not be allow-listed", m)
	}

	// Everything the chain exists to pin, or that an attacker would inject,
	// must stay untracked, i.e. rejected unless build produced it.
	for _, m := range []string{
		"/tmp/build/cilock",
		"/tmp/tmp.mnlZiVSOQT/cilock",
		"/tmp/tmp.mnlZiVSOQT/cilock.exe",
		"sub/cilock",
		"cilock2",
		"/tmp/injected.sh",
		"/root/.local/bin/evil",
		"/usr/lib/x86_64-linux-gnu/evil.so",
		"/usr/lib/../../tmp/evil.so",
		"/usr/bin/cosign",
		"/etc/ssl/private/key.pem",
		"/home/runner/work/judge/judge/scripts/release/sign-binary.sh",
	} {
		ok, err := sign.AllowsUntracked(m)
		require.NoError(t, err)
		require.False(t, ok, "%q must not be allow-listed", m)
	}

	// No other step in this policy has artifactsFrom, so none needs a list.
	for name, s := range p.Steps {
		if name != "sign" {
			require.Empty(t, s.AllowedUntracked, "step %q", name)
		}
	}
}
