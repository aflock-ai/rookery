// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"errors"
	"fmt"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	fulciosigner "github.com/aflock-ai/rookery/plugins/signers/fulcio"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// HumanFlag is --human on sign, run and attest.
const HumanFlag = "human"

// HumanFlagUsage is the help text every command that takes --human shares.
const HumanFlagUsage = "Sign as yourself through the platform's browser login (keyless Fulcio, platform TSA), never with a stored or agent credential. " +
	"Use it to sign anything on a machine where an agent is enrolled."

// HumanSignerFlag is --human-signer on sign, run and attest.
const HumanSignerFlag = "human-signer"

// HumanSignerFlagUsage is the help text for --human-signer.
const HumanSignerFlagUsage = "With --human: the email of the person expected to sign, sent to the platform's login as the OIDC login_hint. " +
	"A hint only: it does not constrain the signer, and the certificate names whoever signs in."

// humanRunFlagUsage adds what run and attest do with the evidence: the stored
// `cilock login` session may upload it and nothing else.
const humanRunFlagUsage = HumanFlagUsage + " The evidence uploads with your 'cilock login' session, never the agent's token."

// SelectHumanBrowserSigner turns --human into the platform's interactive
// (browser) Fulcio flow: Fulcio URL, OIDC issuer and client id derived from
// platformURL, and the platform TSA so the short-lived certificate still
// verifies later. Setting the OIDC issuer explicitly is what keeps the keyless
// exchange from filling the token with a stored or agent credential
// (fulcioSignerNeedsToken), so the person who logs in is the signer.
//
// The browser wait is fulciosigner.HumanBrowserLoginWait, with no out-of-band
// code prompt when it runs out. humanSigner, when set, is sent as login_hint.
//
// It refuses --offline, an explicitly empty --platform-url, and any --signer-*
// flag: --human is the choice of who signs, so a second choice conflicts.
func SelectHumanBrowserSigner(cmd *cobra.Command, offline bool, platformURL, humanSigner string, timestampServers *[]string) error {
	if offline || (cmd.Flags().Changed("platform-url") && platformURL == "") {
		return errors.New(`--human signs through the platform's browser login; it cannot be combined with --offline or --platform-url ""`)
	}
	if anySignerFlagChanged(cmd) {
		return errors.New("--human chooses the signer itself (you, logged in through your browser); drop the -k/--signer-* flag")
	}
	pc := platformconfig.Derive(platformURL)
	flags := [][2]string{
		{"signer-fulcio-url", pc.Fulcio},
		{signerFulcioOIDCIssuerFlag, pc.PlatformURL + "/fulcio/oidc"},
		{"signer-fulcio-oidc-client-id", pc.OIDCClientID},
		{"signer-fulcio-oidc-browser-wait", fulciosigner.HumanBrowserLoginWait.String()},
	}
	if humanSigner != "" {
		flags = append(flags, [2]string{"signer-fulcio-oidc-login-hint", humanSigner})
	}
	for _, f := range flags {
		if err := cmd.Flags().Set(f[0], f[1]); err != nil {
			return fmt.Errorf("--human: set %s: %w", f[0], err)
		}
	}
	if len(*timestampServers) == 0 {
		*timestampServers = []string{pc.TSA}
	}
	return nil
}

// ErrHumanSignerWithoutHuman refuses --human-signer on a run that does not
// sign through the browser login, where there is no login to hint.
var ErrHumanSignerWithoutHuman = errors.New("--human-signer names who signs the browser login; it needs --human")

// anySignerFlagChanged mirrors cli.providersFromFlags: any changed signer-*
// flag selects a signer provider.
func anySignerFlagChanged(cmd *cobra.Command) bool {
	changed := false
	cmd.Flags().Visit(func(f *pflag.Flag) {
		if strings.HasPrefix(f.Name, "signer-") {
			changed = true
		}
	})
	return changed
}

// selectHumanSigner applies --human for run and attest. It resolves the
// active platform first (the one `cilock login` last chose), so the browser
// flow targets the same platform the rest of the run derives from.
func (ro *RunOptions) selectHumanSigner(cmd *cobra.Command) error {
	ro.applyActivePlatformDefault(cmd)
	return SelectHumanBrowserSigner(cmd, ro.Offline, ro.PlatformURL, ro.HumanSigner, &ro.TimestampServers)
}

// resolveHumanUploader is resolvePlatformIdentity under --human. The enrolled
// agent credential is not read: it neither signs nor uploads a person's
// evidence. The stored login session uploads, and only uploads:
// applyPlatformCredential does not exchange it for a signing token, because the
// OIDC issuer --human set leaves the fulcio signer needing none.
//
// With no session, an upload to the platform's own Archivista would go out
// unauthenticated after the browser login and fail there, so it is refused
// now, before the browser opens.
func (ro *RunOptions) resolveHumanUploader(cmd *cobra.Command, pc platformconfig.PlatformConfig) bool {
	if cred, err := auth.LookupAny(ro.PlatformURL); err == nil && cred != nil {
		ro.applyPlatformCredential(cmd, cred, pc)
		return true
	}
	if ro.ArchivistaOptions.Enable && !ro.ArchivistaOptions.hasExplicitAuthorization() && sameOrigin(ro.ArchivistaOptions.Url, pc.Archivista) {
		ro.agentIdentityErr = fmt.Errorf("--human signs as you through the browser, but uploading to %s needs your login session: "+
			"run 'cilock login --platform-url %s' first, or pass --enable-archivista=false to sign without uploading",
			pc.Archivista, ro.PlatformURL)
	}
	return false
}
