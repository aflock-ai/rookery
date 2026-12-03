// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"errors"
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

// errNoAgent is enrolledAgentBearer's answer when no agent is enrolled for the
// platform; `cilock token` then falls back to the human session.
var errNoAgent = errors.New("no agent principal enrolled")

// enrolledAgentBearer exchanges the enrolled agent's credential for url and returns
// the platform bearer the exchange returns. It returns errNoAgent (wrapped,
// naming the platform) when no agent is stored; any other error means an
// agent is stored and cannot be used, which no caller may paper over with a
// different identity.
func enrolledAgentBearer(url string) (string, error) {
	cred, err := auth.ResolveAgentCredential(url)
	if err != nil {
		return "", err
	}
	if cred == nil {
		return "", fmt.Errorf("%w for %s; run `cilock enroll agent --platform-url %s`",
			errNoAgent, auth.NormalizeURL(url), auth.NormalizeURL(url))
	}
	return bearerForAgent(url, cred)
}

// bearerForAgent exchanges this agent credential for its platform bearer.
func bearerForAgent(url string, cred *auth.AgentCredential) (string, error) {
	// The same eligibility check `cilock agent status` reports and
	// `cilock run` refuses on, so an expired credential is never presented.
	if err := cred.CheckSigningEligibility(time.Now()); err != nil {
		return "", fmt.Errorf("agent %s (tenant %s) cannot be used: %w", cred.AgentID, cred.TenantID, err)
	}
	id, err := auth.ExchangeAgentCredential(url, *cred)
	if err != nil {
		return "", fmt.Errorf("agent %s (tenant %s) was not exchanged: %w", cred.AgentID, cred.TenantID, err)
	}
	if id.UploadToken == "" {
		return "", fmt.Errorf("%s minted no platform bearer for agent %s (tenant %s); the platform predates agent bearers or has no JWT signer",
			auth.NormalizeURL(url), cred.AgentID, cred.TenantID)
	}
	return id.UploadToken, nil
}

// AgentBearerCmd is `cilock token --agent-only` under its older name: the enrolled
// agent's bearer or an error, never the human session. It is for a program
// that reads the pipe, such as jade, which must never present a person's
// account. It refuses a terminal.
func AgentBearerCmd() *cobra.Command {
	var platformURL string
	cmd := &cobra.Command{
		Use:   "bearer",
		Short: "Write the enrolled agent's short-lived platform bearer to a pipe (cilock token --agent-only)",
		Long: "The same as `cilock token --agent-only`. Exchange this machine's enrolled agent credential\n" +
			"and write the platform bearer it returns to stdout, for a program reading the pipe. The\n" +
			"bearer uploads evidence and reads the agent's own tenant's evidence, and expires with the\n" +
			"exchange (two hours at most). It refuses to write to a terminal. A missing, pending,\n" +
			"expired or refused agent is an error naming the agent, and nothing is written to stdout.",
		Example:       "  cilock agent bearer --platform-url https://platform.example.com | program-that-reads-it\n",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return writeToken(cmd.OutOrStdout(), "cilock agent bearer", platformURL, true)
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	return cmd
}

// writeToken is the one implementation behind `cilock token` and
// `cilock agent bearer`: the agent's bearer when one is enrolled, else (unless
// agentOnly) the human session's token, written to out and never to a
// terminal.
func writeToken(out io.Writer, verb, platformURL string, agentOnly bool) error {
	url := platformURL
	if url == "" {
		url = config.DefaultPlatformURL
	}
	if agentBearerIsTerminal(out) {
		return fmt.Errorf("%s: refusing to write a bearer to a terminal; pipe it into the program that needs it", verb)
	}
	tok, err := presentedBearer(url, agentOnly)
	if err != nil {
		return fmt.Errorf("%s: %w", verb, err)
	}
	_, err = fmt.Fprintln(out, tok)
	return err
}

// presentedBearer is the bearer this machine presents to url: the enrolled
// agent's when one is stored, else (unless agentOnly) the person's session
// token. A stored agent that cannot be used is an error, never the person.
func presentedBearer(url string, agentOnly bool) (string, error) {
	tok, err := enrolledAgentBearer(url)
	if errors.Is(err, errNoAgent) && !agentOnly {
		return humanToken(url)
	}
	return tok, err
}

// humanToken is the token of the person's live session for url: `cilock
// login`, or a `jctl auth login` read through.
func humanToken(url string) (string, error) {
	res, err := auth.Resolve(url, auth.ForBearer)
	if err != nil {
		return "", err
	}
	if res == nil || res.Credential == nil || res.Token == "" {
		return "", errNotSignedIn(url)
	}
	return res.Token, nil
}

// errNotSignedIn names both ways to give this machine a platform identity.
func errNotSignedIn(url string) error {
	u := auth.NormalizeURL(url)
	return fmt.Errorf("not signed in to %s: run `cilock login --platform-url %s` (a person), or `cilock enroll agent --platform-url %s` (this machine)", u, u, u)
}
