// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"strings"

	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// warnFileKeyInCI logs one warning when a detected CI job signs with a
// --signer-file-* key: the masked-variable pattern of #24734. The key sits
// where the job can read it, so it is long-lived and copyable, and a verifier
// sees only a raw key. KMS, Vault and SPIFFE signers keep the key out of the
// job and are not warned about. It never refuses: the run signs as asked
// (docs/design/planned/restricted-runner-signing.md).
func warnFileKeyInCI(cmd *cobra.Command) {
	provider := auth.CIProviderFromEnv(osGetenv)
	if provider == auth.CINone {
		return
	}
	fileKey := false
	cmd.Flags().Visit(func(f *pflag.Flag) {
		if strings.HasPrefix(f.Name, "signer-file-") {
			fileKey = true
		}
	})
	if !fileKey {
		return
	}
	log.Warnf("signing with a file key in a %s CI job: a key the job can read is long-lived and anyone who can edit the job can copy it; "+
		"cilock verify reports a raw key, or a certificate valid over 24h, as weaker evidence. Sign keyless instead: give the job an OIDC token for aud sigstore "+
		"(GitLab id_tokens:, GitHub id-token: write) and drop --signer-file-*; it needs egress to the platform URL, plus the provider's OIDC token endpoint "+
		"where the token is fetched at run time (GitHub, Buildkite, CircleCI)", provider)
}
