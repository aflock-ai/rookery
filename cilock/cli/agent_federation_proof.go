// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
)

// Flag names of `cilock agent federation-proof`. jade builds its argv from
// the same strings (jade/cmd/agent_aws.go); TestFederationProofArgvMatchesCilock
// in jade reads this file, so a rename here fails there.
const (
	federationProofUse          = "federation-proof"
	federationProofAudienceFlag = "audience"
)

// AgentFederationProofCmd signs a device-bound agent's federation proof for
// one audience and writes it as one JSON line to a pipe
// (docs/design/planned/agent-federation-proof-of-possession.md §3.5). The
// caller (jade) POSTs it to the platform's federation door; cilock never
// calls that door, never sees the token and never talks to a cloud API. The
// only caller input is the audience: the door and the digest layout are fixed
// here, so the key signs nothing but a federation proof for this agent.
func AgentFederationProofCmd() *cobra.Command {
	var platformURL, audience string
	cmd := &cobra.Command{
		Use:   federationProofUse,
		Short: "Write a device-bound agent's single-use federation proof for one audience to a pipe",
		Long: "Sign a 60-second, single-use proof with this machine's agent device key, for the\n" +
			"platform's federation door and one audience, and write {tenant_id, agent_id, nonce,\n" +
			"proof} as one JSON line to stdout. It refuses a terminal and a bearer principal.",
		Example:       "  cilock agent federation-proof --audience sts.amazonaws.com | program-that-reads-it\n",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			url := platformURL
			if url == "" {
				url = config.DefaultPlatformURL
			}
			out := cmd.OutOrStdout()
			if agentBearerIsTerminal(out) {
				return fmt.Errorf("cilock agent federation-proof: refusing to write a proof to a terminal; pipe it into the program that needs it")
			}
			cred, err := auth.ResolveAgentCredential(url)
			if err != nil {
				return fmt.Errorf("cilock agent federation-proof: %w", err)
			}
			if cred == nil {
				return fmt.Errorf("cilock agent federation-proof: no agent principal enrolled for %s; run `cilock enroll agent --tenant <tenant-uuid> --device --device-key tpm --platform-url %s` (on a Mac, --device-key secure_enclave)",
					auth.NormalizeURL(url), auth.NormalizeURL(url))
			}
			if err := cred.CheckSigningEligibility(time.Now()); err != nil {
				return fmt.Errorf("cilock agent federation-proof: agent %s (tenant %s) cannot be used: %w", cred.AgentID, cred.TenantID, err)
			}
			p, err := auth.SignAgentFederationProof(url, *cred, audience)
			if err != nil {
				return fmt.Errorf("cilock agent federation-proof: %w", err)
			}
			line, err := json.Marshal(p)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(out, string(line))
			return err
		},
	}
	cmd.Flags().StringVar(&audience, federationProofAudienceFlag, "", "the federation audience the proof is for (required)")
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	_ = cmd.MarkFlagRequired(federationProofAudienceFlag)
	return cmd
}
