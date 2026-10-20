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

import "github.com/spf13/cobra"

type verifyBundleOptions struct {
	bundle      string
	san         string
	issuer      string
	key         string
	trustedRoot string
	staging     bool
}

// VerifyBundleCmd verifies a Sigstore bundle. Its flags are the
// sigstore-conformance CLI protocol's verify-bundle.
func VerifyBundleCmd() *cobra.Command {
	o := verifyBundleOptions{}
	cmd := &cobra.Command{
		Use:   "verify-bundle --bundle FILE (--certificate-identity SAN --certificate-oidc-issuer URL | --key PEM) [--trusted-root FILE] [--staging] FILE|sha256:DIGEST",
		Short: "Verify a Sigstore bundle (application/vnd.dev.sigstore.bundle*)",
		Example: "  # Verify a keyless GitHub Actions signature over a release artifact\n" +
			"  cilock verify-bundle --bundle app.sigstore.json --certificate-identity https://github.com/acme/app/.github/workflows/release.yml@refs/tags/v1.2.0 --certificate-oidc-issuer https://token.actions.githubusercontent.com app.tar.gz\n" +
			"\n" +
			"  # Verify a managed-key signature against a digest\n" +
			"  cilock verify-bundle --bundle app.sigstore.json --key cosign.pub sha256:3f0a9c1e7b2d4a5f8e6c0b1d2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0a1f\n", // gitleaks:allow (example digest in help text)
		Long: `Verify a Sigstore bundle under the Sigstore client verification procedure.

A certificate-signed bundle must match both --certificate-identity (the exact
SAN) and --certificate-oidc-issuer (the exact issuer). Neither can be empty.
A bundle signed by a managed key is verified with --key instead.

Every check the trusted root can back is required. An SCT is required if the
root distributes CT logs, and a transparency-log entry if it distributes Rekor
logs. The signing time comes from a TSA timestamp or a log inclusion promise
that the root can verify. Without --trusted-root, the public-good trusted root
(or staging, with --staging) is fetched over TUF.

The artifact is a file path, or its digest as <sha256|sha384|sha512>:<hex>.

verify-bundle needs sigstore-go, which the default build of cilock (the
release binaries included) leaves out. Without it the command refuses
before reading anything and names the build:
go build -tags sigstore_verify ./cmd/cilock`,
		Args:              cobra.ExactArgs(1),
		DisableAutoGenTag: true,
		SilenceErrors:     true,
		SilenceUsage:      true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return verifyBundleRunE(cmd, o, args[0])
		},
	}
	cmd.Flags().StringVar(&o.bundle, "bundle", "", "Path to the Sigstore bundle")
	cmd.Flags().StringVar(&o.san, "certificate-identity", "", "Expected certificate SAN (exact match)")
	cmd.Flags().StringVar(&o.issuer, "certificate-oidc-issuer", "", "Expected certificate OIDC issuer (exact match)")
	cmd.Flags().StringVar(&o.key, "key", "", "PEM public key, for a bundle signed by a managed key")
	cmd.Flags().StringVar(&o.trustedRoot, "trusted-root", "", "Path to trusted_root.json (default: public-good over TUF)")
	cmd.Flags().BoolVar(&o.staging, "staging", false, "Use the Sigstore staging trusted root (over TUF)")
	return cmd
}
