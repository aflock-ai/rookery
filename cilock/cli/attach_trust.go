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
	"fmt"

	"github.com/aflock-ai/rookery/cilock/internal/ociattach"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/spf13/cobra"
)

// replaceTrustFlags name the roots --replace trusts to call a VSA already
// attached newer than the one being attached (8c rule 6). They are spelled
// as cilock verify spells them, and default the same way: to the roots this
// cilock embeds. A root counts only with a signer pinned by --policy-emails
// or --policy-uris: a shared CA such as Fulcio issues to anyone.
type replaceTrustFlags struct {
	caRoots, caIntermediates, timestampChains, emails, uris []string
}

func (f *replaceTrustFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringSliceVar(&f.caRoots, "policy-ca-roots", nil,
		"with --replace: CA root PEM files an attached VSA's signature must chain to before it can make this one stale (default: the roots this cilock embeds)")
	cmd.Flags().StringSliceVar(&f.caIntermediates, "policy-ca-intermediates", nil,
		"with --replace: intermediate CA PEM files for --policy-ca-roots")
	cmd.Flags().StringSliceVar(&f.timestampChains, "policy-timestamp-servers", nil,
		"with --replace: timestamp authority certificate chain PEM files an attached VSA's RFC 3161 token must verify against (default: the authorities this cilock embeds)")
	cmd.Flags().StringSliceVar(&f.emails, "policy-emails", nil,
		"with --replace: signer emails an attached VSA's certificate must name before it can make this one stale; without this or --policy-uris no CA root is trusted")
	cmd.Flags().StringSliceVar(&f.uris, "policy-uris", nil,
		"with --replace: signer URIs an attached VSA's certificate must name before it can make this one stale; without this or --policy-emails no CA root is trusted")
}

// resolve assembles the trust the way cilock verify assembles policy
// signature trust. Empty trust is not an error: nothing then counts as
// newer, and a note says so.
func (f replaceTrustFlags) resolve(cmd *cobra.Command) (ociattach.ReplaceTrust, error) {
	vo := options.VerifyOptions{
		PolicyCARootPaths:         f.caRoots,
		PolicyCAIntermediatePaths: f.caIntermediates,
		PolicyTimestampServers:    f.timestampChains,
	}
	emb, err := loadEmbeddedPolicyTrust(vo)
	if err != nil {
		return ociattach.ReplaceTrust{}, err
	}
	st, err := resolvePolicySignatureTrust(&vo, emb, false)
	if err != nil {
		return ociattach.ReplaceTrust{}, fmt.Errorf("--replace trust: %w", err)
	}
	t := ociattach.ReplaceTrust{Roots: st.roots, Intermediates: st.intermediates, Emails: f.emails, URIs: f.uris, Timestamps: st.timestampVerifiers}
	if t.Empty() {
		if _, err := fmt.Fprintln(cmd.ErrOrStderr(), "note: --replace trusts no VSA signer, so no VSA already attached can make this one stale; pass --policy-emails or --policy-uris naming the signer, with --policy-ca-roots and --policy-timestamp-servers if the embedded ones are not its CA and authority"); err != nil {
			return t, err
		}
	}
	return t, nil
}
