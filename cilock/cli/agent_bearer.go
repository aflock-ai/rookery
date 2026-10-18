// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// agentBearerIsTerminal reports whether w is a terminal. A package variable so
// a test can stand in for one.
var agentBearerIsTerminal = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// AgentBearerCmd exchanges the enrolled agent's credential and writes the
// platform bearer the exchange returns, and nothing else, to stdout. The
// bearer authenticates the agent to the platform's Archivista: upload, and a
// read of its own tenant's evidence. It is for a program that reads the
// pipe, such as jade: that program then never reads the refresh credential and
// never reimplements the exchange. It refuses a terminal, so the bearer does
// not land on a screen or in scrollback.
func AgentBearerCmd() *cobra.Command {
	var platformURL string
	cmd := &cobra.Command{
		Use:   "bearer",
		Short: "Write the enrolled agent's short-lived platform bearer to a pipe",
		Long: "Exchange this machine's enrolled agent credential and write the platform bearer it\n" +
			"returns to stdout, for a program reading the pipe. The bearer uploads evidence and reads\n" +
			"the agent's own tenant's evidence, and expires with the exchange (two hours at most).\n" +
			"It refuses to write to a terminal. A missing, pending, expired or refused agent is an\n" +
			"error naming the agent, and nothing is written to stdout.",
		Example:       "  cilock agent bearer --platform-url https://platform.example.com | program-that-reads-it\n",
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
				return fmt.Errorf("cilock agent bearer: refusing to write a bearer to a terminal; pipe it into the program that needs it")
			}
			cred, err := auth.ResolveAgentCredential(url)
			if err != nil {
				return fmt.Errorf("cilock agent bearer: %w", err)
			}
			if cred == nil {
				return fmt.Errorf("cilock agent bearer: no agent principal enrolled for %s; run `cilock enroll agent --platform-url %s`",
					auth.NormalizeURL(url), auth.NormalizeURL(url))
			}
			// The same eligibility check `cilock agent status` reports and
			// `cilock run` refuses on, so an expired credential is never
			// presented.
			if err := cred.CheckSigningEligibility(time.Now()); err != nil {
				return fmt.Errorf("cilock agent bearer: agent %s (tenant %s) cannot be used: %w", cred.AgentID, cred.TenantID, err)
			}
			id, err := auth.ExchangeAgentCredential(url, *cred)
			if err != nil {
				return fmt.Errorf("cilock agent bearer: agent %s (tenant %s) was not exchanged: %w", cred.AgentID, cred.TenantID, err)
			}
			if id.UploadToken == "" {
				return fmt.Errorf("cilock agent bearer: %s minted no platform bearer for agent %s (tenant %s); the platform predates agent bearers or has no JWT signer",
					auth.NormalizeURL(url), cred.AgentID, cred.TenantID)
			}
			_, err = fmt.Fprintln(out, id.UploadToken)
			return err
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	return cmd
}
