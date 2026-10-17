// jade:ring local

package options

import (
	"context"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/aflock-ai/rookery/attestation/signer/kms"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"
)

type fakeKMSClientOptions struct{}

func (fakeKMSClientOptions) ProviderName() string        { return "fakekms" }
func (fakeKMSClientOptions) Init() []registry.Configurer { return nil }

func kmsFlagNames(t *testing.T) []string {
	t.Helper()
	cmd := &cobra.Command{Use: "x"}
	var so SignerOptions
	var vo VerifierOptions
	so.AddFlags(cmd)
	vo.AddFlags(cmd)
	var names []string
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		if strings.HasPrefix(f.Name, "signer-kms-") || strings.HasPrefix(f.Name, "verifier-kms-") {
			names = append(names, f.Name)
		}
	})
	return names
}

// TestKMSFlagsFollowLinkedBackends (#13282): the kms signer and verifier are
// registered in every build, but a kms ref resolves only through a backend a
// build links with kms.AddProvider. With none linked the --signer-kms-* and
// --verifier-kms-* flags can only fail at signing time, so they are not
// registered; a build that links a backend registers them.
func TestKMSFlagsFollowLinkedBackends(t *testing.T) {
	require.Empty(t, kms.ProviderOptions(), "this test assumes the options test binary links no KMS backend")
	require.Empty(t, kmsFlagNames(t), "no KMS backend is linked, so no KMS flag may be registered")

	// AddProvider has no inverse, so drop the fake's options entry afterwards;
	// its init stays in kms.SupportedProviders() under a scheme no real ref uses.
	const scheme = "fakekms-13282://"
	kms.AddProvider(scheme, fakeKMSClientOptions{}, func(context.Context, *kms.KMSSignerProvider) (cryptoutil.Signer, error) {
		return nil, nil
	})
	t.Cleanup(func() { delete(kms.ProviderOptions(), scheme) })

	got := kmsFlagNames(t)
	for _, want := range []string{
		"signer-kms-ref", "signer-kms-hashType", "signer-kms-keyVersion",
		"verifier-kms-ref", "verifier-kms-hashType", "verifier-kms-keyVersion",
	} {
		require.Contains(t, got, want, "a linked KMS backend must keep the KMS flags")
	}
}
