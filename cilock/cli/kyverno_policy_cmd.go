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

// platformSignerSubject is the identity the platform signs VSAs as.
const platformSignerSubject = "judge-internal@testifysec.com"

type kyvernoPolicyOptions struct {
	keyless      bool
	platformURL  string
	images       []string
	name         string
	namespace    string
	subject      string
	issuer       string
	action       string
	policyDigest string
}

func kyvernoPolicyCmd() *cobra.Command {
	var o kyvernoPolicyOptions
	cmd := &cobra.Command{
		Use:   "policy --keyless --platform-url URL --image GLOB",
		Short: "Render a Kyverno ImageValidatingPolicy that admits on the platform's keyless VSA",
		Long: `policy --keyless prints a Kyverno ImageValidatingPolicy (or, with --namespace, a
NamespacedImageValidatingPolicy) that admits a pod only when each image carries a PASSED
VSA signed keyless by the platform, about that image's digest. Every container kind is
checked (containers, initContainers, ephemeralContainers), on pod create and update and
on the pods/ephemeralcontainers subresource that kubectl debug writes to.

--policy-digest pins the policy: the PASSED VSA must name that policy's sha256 as
policy.digest.sha256, so a PASSED verdict about any other policy admits nothing. Deny
requires it; Audit may render without it.

The trust it needs is inline in the policy as a Sigstore trusted root, built from the
platform's discovery document: the Fulcio CA chain (signing.trust_bundle_pem) and the TSA
chain (signing.tsa_cert_chain_url). No transparency log or CT log is named, so the
policy sets insecureIgnoreTlog and insecureIgnoreSCT, and Kyverno verifies the
certificate at the RFC 3161 time. Nothing process-wide changes: every other policy on
the cluster keeps public-good Sigstore. Design:
docs/design/planned/kyverno-keyless-platform-vsa.md §2.

Kyverno still initializes its public-good TUF client for a keyless attestor, so the
cluster needs egress to it (or a mirror) even though this root is inline.

The image must carry the VSA as a Sigstore bundle referrer: cilock attach, with
--trust-bundle naming the same signing.trust_bundle_pem.

After the policy, the output carries a second document: a ClusterRole that lets
Kyverno's admission and reports controllers read pods/ephemeralcontainers (through
Kyverno's aggregation labels). Kyverno's default RBAC cannot read that subresource, so
without the role the policy stays ready=false. kubectl apply -f applies both. The role
is cluster-scoped even with --namespace, so whoever applies the file needs permission to
create ClusterRoles; a namespace administrator without it gets Forbidden on the role and
a policy that stays not ready, and a cluster administrator must apply the role.`,
		Example: "  cilock kyverno policy --keyless --platform-url https://platform.testifysec.com \\\n" +
			"    --image 'registry.example.com/acme/*' --policy-digest \"$POLICY_SHA256\" > keyless-vsa.yaml",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return kyvernoPolicyRunE(cmd, o)
		},
	}
	cmd.Flags().BoolVar(&o.keyless, "keyless", false, "render the keyless policy (the only kind this command renders today)")
	cmd.Flags().StringVar(&o.platformURL, "platform-url", "", "the platform whose discovery document supplies the trust (https)")
	cmd.Flags().StringArrayVar(&o.images, "image", nil, "image reference glob the policy applies to (repeatable)")
	cmd.Flags().StringVar(&o.name, "name", "judge-keyless-vsa", "policy name")
	cmd.Flags().StringVar(&o.namespace, "namespace", "", "render a NamespacedImageValidatingPolicy in this namespace")
	cmd.Flags().StringVar(&o.subject, "subject", platformSignerSubject, "the signer's certificate subject (the platform signs VSAs as this identity)")
	cmd.Flags().StringVar(&o.issuer, "issuer", "", "the signer's OIDC issuer (default: discovery's signing.fulcio_oidc_issuer)")
	cmd.Flags().StringVar(&o.action, "action", "Deny", "validationActions: Deny or Audit")
	cmd.Flags().StringVar(&o.policyDigest, "policy-digest", "", "sha256 (64 lowercase hex) of the signed policy the PASSED VSA must name as policy.digest.sha256; required with --action Deny")
	return cmd
}
