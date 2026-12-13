// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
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
		return "", fmt.Errorf("%w for %s; run `cilock enroll agent --tenant <tenant-uuid> --platform-url %s`",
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

// mcpBearerForAgent exchanges this agent credential naming resource and
// returns the MCP access token the platform mints for it. A platform that
// answers without one predates it, or has no JWT signer: an error, never the
// upload bearer in its place, which is for another audience.
func mcpBearerForAgent(ctx context.Context, platformURL, resource string, cred *auth.AgentCredential) (string, error) {
	if err := cred.CheckSigningEligibility(time.Now()); err != nil {
		return "", fmt.Errorf("agent %s (tenant %s) cannot be used: %w", cred.AgentID, cred.TenantID, err)
	}
	id, err := auth.ExchangeAgentCredentialFor(ctx, platformURL, *cred, resource)
	if err != nil {
		return "", fmt.Errorf("agent %s (tenant %s) was not exchanged: %w", cred.AgentID, cred.TenantID, err)
	}
	if id.MCPToken == "" {
		return "", fmt.Errorf("%s minted no MCP access token for agent %s (tenant %s); the platform predates agent MCP tokens or has no JWT signer",
			auth.NormalizeURL(platformURL), cred.AgentID, cred.TenantID)
	}
	return id.MCPToken, nil
}

// checkResourceOrigin refuses a resource whose origin (scheme, host and port)
// is not the platform URL's, before any network call, so a misconfigured
// client never asks the platform for a token meant for another host. It
// checks the origin only: the platform decides which path it will serve.
func checkResourceOrigin(platformURL, resource string) error {
	want, err := url.Parse(auth.NormalizeURL(platformURL))
	if err != nil || want.Host == "" {
		return fmt.Errorf("platform URL %q is not a URL", platformURL)
	}
	// The value is never echoed: a URL with userinfo carries a credential, and
	// this error reaches a header helper's logs.
	got, err := url.Parse(resource)
	if err != nil || got.Scheme == "" || got.Host == "" {
		return errors.New("--resource is not an absolute URL")
	}
	if got.User != nil {
		return errors.New("--resource carries credentials in its URL; pass the platform's MCP URL alone")
	}
	if !strings.EqualFold(got.Scheme, want.Scheme) || !strings.EqualFold(got.Host, want.Host) {
		return fmt.Errorf("--resource is not on the platform origin %s://%s; refusing to ask for a token meant for another host",
			want.Scheme, want.Host)
	}
	return nil
}

// checkBearerArgs refuses, before any network call, every argument shape that
// could print the wrong token: an unknown format, a --resource that was set
// but blank, --format headers without a resource (an upload bearer is never
// printed as an MCP client's Authorization header), and a resource off the
// platform origin.
func checkBearerArgs(platform, resource string, resourceSet bool, format string) error {
	if _, err := formatBearer("", format); err != nil {
		return err
	}
	if resourceSet && strings.TrimSpace(resource) == "" {
		return errors.New("--resource was given but is empty; pass the platform's MCP URL or leave --resource off")
	}
	if format == bearerFormatHeaders && resource == "" {
		return errors.New("--format headers needs --resource: it prints an MCP client's Authorization header, and the upload bearer is never printed as one")
	}
	if resource == "" {
		return nil
	}
	return checkResourceOrigin(platform, resource)
}

const (
	bearerFormatToken   = "token"
	bearerFormatHeaders = "headers"
)

// formatBearer renders tok for the chosen format: the bare token and a
// newline, one JSON object {"token":"<token>"} (what --json asks for), or
// exactly one JSON object a client's header helper reads
// ({"Authorization":"Bearer <token>"}).
func formatBearer(tok, format string) (string, error) {
	switch format {
	case bearerFormatToken:
		return tok + "\n", nil
	case formatJSON:
		return encodeBearerObject(map[string]string{"token": tok})
	case bearerFormatHeaders:
		return encodeBearerObject(map[string]string{"Authorization": "Bearer " + tok})
	}
	return "", fmt.Errorf("--format %q is not one of %s, %s, %s", format, bearerFormatToken, formatJSON, bearerFormatHeaders)
}

// encodeBearerObject is v as one JSON object and a newline, unescaped so a
// token reads back byte for byte.
func encodeBearerObject(v map[string]string) (string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return b.String(), nil
}

// writeAgentBearer is the agent-only bearer, or with a resource the agent's
// MCP access token for it, written to out in format and never to a terminal.
// Every local check (format, terminal, resource origin) runs before the
// exchange, so a refused request costs the platform nothing.
//
// resourceSet is whether --resource was given at all. A header helper that
// runs `--resource "$MCP_RESOURCE"` with the variable empty gives an empty
// value, which must be an error and never the upload bearer: --resource that
// was set but blank is refused, and --format headers, which exists for MCP
// clients' Authorization headers, needs a non-empty resource, because an
// upload bearer must never be printed as one.
func writeAgentBearer(out io.Writer, verb, platformURL, resource string, resourceSet bool, format string) error {
	platform := platformURL
	if platform == "" {
		platform = config.DefaultPlatformURL
	}
	// No fallback for an empty format: cobra supplies "token" when the flag is
	// omitted, so an empty value was set on purpose (an unset variable in a
	// helper), and checkBearerArgs refuses it before any exchange.
	if err := checkBearerArgs(platform, resource, resourceSet, format); err != nil {
		return fmt.Errorf("%s: %w", verb, err)
	}
	if agentBearerIsTerminal(out) {
		return fmt.Errorf("%s: refusing to write a bearer to a terminal; pipe it into the program that needs it", verb)
	}
	cred, err := auth.ResolveAgentCredential(platform)
	if err != nil {
		return fmt.Errorf("%s: %w", verb, err)
	}
	if cred == nil {
		return fmt.Errorf("%s: %w for %s; run `cilock enroll agent --tenant <tenant-uuid> --platform-url %s`", verb, errNoAgent, auth.NormalizeURL(platform), auth.NormalizeURL(platform))
	}
	var tok string
	if resource != "" {
		tok, err = mcpBearerForAgent(context.Background(), platform, resource, cred)
	} else {
		tok, err = bearerForAgent(platform, cred)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", verb, err)
	}
	text, err := formatBearer(tok, format)
	if err != nil {
		return fmt.Errorf("%s: %w", verb, err)
	}
	_, err = io.WriteString(out, text)
	return err
}

// AgentBearerCmd is `cilock token --agent-only` under its older name: the enrolled
// agent's bearer or an error, never the human session. It is for a program
// that reads the pipe, such as jade, which must never present a person's
// account. It refuses a terminal.
func AgentBearerCmd() *cobra.Command {
	var platformURL, resource, format string
	cmd := &cobra.Command{
		Use:   "bearer",
		Short: "Write the enrolled agent's short-lived platform bearer to a pipe (cilock token --agent-only)",
		Long: "The same as `cilock token --agent-only`. Exchange this machine's enrolled agent credential\n" +
			"and write the platform bearer it returns to stdout, for a program reading the pipe. The\n" +
			"bearer uploads evidence and reads the agent's own tenant's evidence, and expires with the\n" +
			"exchange (two hours at most). It refuses to write to a terminal. A missing, pending,\n" +
			"expired or refused agent is an error naming the agent, and nothing is written to stdout.\n\n" +
			"With --resource (the platform's MCP URL) it writes the agent's MCP access token instead: 15\n" +
			"minutes, for the hosted MCP only. --format headers writes one JSON object,\n" +
			"{\"Authorization\":\"Bearer <token>\"}, for a client that runs a header helper (Claude Code\n" +
			"headersHelper). Codex cannot run a helper: it takes a static header or bearer_token_env_var,\n" +
			"so re-run this command for each 15-minute token.",
		Example: "  cilock agent bearer --platform-url https://platform.example.com | program-that-reads-it\n" +
			"  cilock agent bearer --platform-url https://platform.example.com --resource https://platform.example.com/mcp --format headers\n",
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return writeAgentBearer(cmd.OutOrStdout(), "cilock agent bearer", platformURL, resource, cmd.Flags().Changed("resource"), format)
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "TestifySec platform URL (default "+config.DefaultPlatformURL+")")
	cmd.Flags().StringVar(&resource, "resource", "", "write the MCP access token for this resource (the platform's /mcp URL) instead of the upload bearer; its origin must be the platform URL's")
	cmd.Flags().StringVar(&format, "format", bearerFormatToken, "output: token (the bare token), json (one object, {\"token\":\"<token>\"}) or headers (one object, {\"Authorization\":\"Bearer <token>\"}, needs --resource)")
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
	return fmt.Errorf("not signed in to %s: run `cilock login --platform-url %s` (a person), or `cilock enroll agent --tenant <tenant-uuid> --platform-url %s` (this machine)", u, u, u)
}
