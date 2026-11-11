// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os/exec"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
)

// `cilock pushgate connect '<setup link>'` redeems a Pushgate setup link,
// stores the push credential in cilock's owner-only store, and sets ONE push
// URL, pushgate::<gate repository URL>
// (docs/design/pushgate-connect-architecture.md, option O2). It writes no
// credential.* configuration: on every push, git-remote-pushgate makes
// cilock's helper the only one git asks, with the path, inside that push's own
// process. So connect predicts nothing about a later push's config, holds no
// config transaction, and has nothing to roll back.

const (
	pushgateRemoteName = "pushgate"
	originRemoteName   = "origin"
	pushgateUsername   = "pushgate"
)

var (
	// lookPathTransport finds the git-remote-pushgate git will start.
	lookPathTransport = func() (string, error) { return exec.LookPath(pushgateTransportName) }
	// runConnectGit runs one git command. Its arguments never carry the
	// credential.
	runConnectGit = func(ctx context.Context, args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "git", args...).Output() //nolint:gosec // G204: fixed executable; validated remote names and URLs
		return strings.TrimSpace(string(out)), err
	}
)

func pushgateConnectCmd() *cobra.Command {
	var platformURL string
	cmd := &cobra.Command{
		Use:   "connect <setup-link>",
		Short: "Redeem a " + pushgateDisplayName + " setup link and push through the gate without a credential in any URL",
		Long: `Redeem a ` + pushgateDisplayName + ` setup link and configure this clone to push through the gate.

The push credential goes to cilock's owner-only store, never into a remote URL,
a git config value or the terminal. connect sets one push URL,
pushgate::https://<gate>/gh/<owner>/<repo>.git: on origin when delivery is
enabled, otherwise on a ` + "`pushgate`" + ` remote. git runs git-remote-pushgate (installed
next to cilock) for that URL, and on every push it makes cilock's credential
helper the only one git asks. Connecting again replaces the stored credential.`,
		Example: `  # SETUP_LINK is the link your human gave you. It contains "&", so quote it
  # in the shell: cilock pushgate connect 'https://pushgate.dev/gh/...'
  cilock pushgate connect $SETUP_LINK

  # Or pass it on stdin, so it is in no process's arguments
  cilock pushgate connect - < setup-link.txt`,
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			link := args[0]
			if link == "-" {
				// The link from stdin, first line only, so a caller that relays
				// it never puts a single-use capability in any argv.
				line, err := bufio.NewReader(io.LimitReader(cmd.InOrStdin(), 8192)).ReadString('\n')
				if err != nil && !errors.Is(err, io.EOF) {
					return fmt.Errorf("reading the setup link from stdin: %w", err)
				}
				if link = strings.TrimSpace(line); link == "" {
					return errors.New("no setup link on stdin; nothing was sent")
				}
			}
			return runPushgateConnect(cmd.Context(), link, platformURL, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&platformURL, "platform-url", "", "Platform whose discovery names the trusted Pushgate origin (default: selected login)")
	return cmd
}

func runPushgateConnect(ctx context.Context, rawLink, platformURL string, out io.Writer) error {
	platformURL, trusted, err := resolveConnectOrigin(platformURL)
	if err != nil {
		return err
	}
	link, err := parsePushgateSetupLink(rawLink, trusted)
	if err != nil {
		return err
	}
	transport, err := connectPreflight(ctx)
	if err != nil {
		return err
	}
	r, err := redeemPushgateSetupLink(ctx, link)
	if err != nil {
		return err
	}
	pushURL, err := validateRedemption(r, link, trusted)
	if err != nil {
		return err
	}
	if err := checkEnrolledScope(platformURL, r.RepositoryID); err != nil {
		return err
	}
	key := pushURL.String()
	// Stored before any config is written: nothing hands a stored credential
	// to anyone but git-remote-pushgate, for exactly this URL, so a failure
	// below wastes nothing and needs no rollback.
	if err := auth.SavePushgateCredential(auth.PushgateCredential{
		Key: key, Username: pushgateUsername, Password: r.Credential,
		RepositoryID: r.RepositoryID, ConnectionID: r.ConnectionID, CredentialID: r.CredentialID,
		TenantID: r.TenantID,
	}); err != nil {
		return fmt.Errorf("could not store the push credential: %w; the setup link is spent, so ask for a fresh one", err)
	}
	storePath, _ := auth.PushgateCredentialsPath()
	remote := pushgateRemoteName
	if r.Delivery {
		remote = originRemoteName
	}
	target := pushgateURLPrefix + key
	if err := setPushURL(ctx, remote, target); err != nil {
		return fmt.Errorf("the push credential is stored in %s, but %v; run `git %s`, then push", storePath, err, strings.Join(pushURLCommand(ctx, remote, target), " "))
	}
	// Each push resolves the store from its own environment, so the line says
	// where this one went rather than echoing any variable.
	_, err = fmt.Fprintf(out, "Connected %s/%s through %s.\n  push URL:   git push %s -> %s\n  credential: stored in %s (owner-only); git-remote-pushgate (%s) releases it to this URL only, to a push whose cilock state directory is this one\nNo credential was printed or written to any git config.\n",
		link.owner, link.repo, pushgateDisplayName, remote, target, storePath, transport)
	if err != nil {
		return err
	}
	reportPushRouting(ctx, out, remote, target, trusted)
	return nil
}

// connectPreflight checks everything that needs no credential before the
// single-use link is spent, and returns the transport git will run.
func connectPreflight(ctx context.Context) (string, error) {
	if runtime.GOOS == goosWindows {
		return "", errors.New("cilock pushgate connect does not run on Windows yet: git-remote-pushgate is not measured under Git for Windows (#11537); nothing was sent")
	}
	if _, err := runConnectGit(ctx, "rev-parse", "--show-toplevel"); err != nil {
		return "", errors.New("not inside a git checkout; run connect from the clone that will push; nothing was sent")
	}
	transport, err := lookPathTransport()
	if err != nil {
		return "", errors.New("git-remote-pushgate is not on PATH, so git could not push through the gate; reinstall cilock (the installer links it next to cilock); nothing was sent")
	}
	if err := auth.CheckPushgateCredentialStore(); err != nil {
		return "", fmt.Errorf("the Pushgate credential store cannot be written: %w; nothing was sent", err)
	}
	return transport, nil
}

// pushURLCommand is the one git command that points remote's pushes at target:
// every push URL of the remote is replaced, and a missing pushgate remote is
// added. origin keeps its fetch URL.
func pushURLCommand(ctx context.Context, remote, target string) []string {
	if remote == pushgateRemoteName {
		if _, err := runConnectGit(ctx, "remote", "get-url", remote); err != nil {
			return []string{"remote", "add", remote, target}
		}
	}
	return []string{"config", "--local", "--replace-all", "remote." + remote + ".pushurl", target}
}

func setPushURL(ctx context.Context, remote, target string) error {
	if _, err := runConnectGit(ctx, pushURLCommand(ctx, remote, target)...); err != nil {
		return fmt.Errorf("could not set %s's push URL", remote)
	}
	return nil
}

// reportPushRouting reports, without promising, whether `git push <remote>`
// from this worktree goes only to the gate URL, and which remote URL keys on
// the gate still carry a credential in their userinfo. `--local
// --replace-all` replaces the push URLs this clone's config holds; one from a
// global, included or worktree config still adds a route, and this names it.
// Routing is not connect's guarantee (docs/design/pushgate-connect-architecture.md,
// decision 3): the transport releases the credential only to the URL it was
// redeemed for, and refusing direct pushes is a repository rule, since an
// agent with a GitHub token can push there without any remote at all. Old
// userinfo URLs are listed and never rewritten (decision 4).
//
// It prints no URL text git returned, redacted or not. A config value can
// hold anything (a newline that splits it, a bad escape that defeats a
// parser), so no redaction of it can be shown complete; only connect's own
// target, the remote's name and config key names reach the output.
func reportPushRouting(ctx context.Context, out io.Writer, remote, target string, trusted *url.URL) {
	urls, err := runConnectGit(ctx, "remote", "get-url", "--push", "--all", remote)
	if err != nil || urls != target {
		_, _ = fmt.Fprintf(out, "Note: from this worktree `git push %s` does not go only to %s; `git remote get-url --push --all %s` lists where it goes. Only that gate URL releases the credential.\n", remote, target, remote)
	}
	// --null ends each entry with NUL and puts a newline between key and
	// value, so a value holding a newline stays one value.
	all, err := runConnectGit(ctx, "config", "--null", "--get-regexp", `^remote\..*\.(push)?url$`)
	if err != nil {
		return
	}
	for _, entry := range strings.Split(all, "\x00") {
		key, value, ok := strings.Cut(entry, "\n")
		if !ok || !gateURLWithUserinfo(value, trusted) {
			continue
		}
		_, _ = fmt.Fprintf(out, "Note: %s carries a credential in its URL; it keeps working until that credential is revoked in %s.\n", printableText(key, 200), pushgateDisplayName)
	}
}

// gateURLWithUserinfo reports a URL that carries userinfo on the gate. A
// value net/url refuses counts whenever it holds an '@' anywhere: it cannot be
// shown to be on another host or to carry no credential.
func gateURLWithUserinfo(raw string, trusted *url.URL) bool {
	u, err := url.Parse(stripPushgateTransport(raw))
	if err != nil {
		return strings.Contains(raw, "@")
	}
	return u.User != nil && platformconfig.SameOrigin(u.String(), trusted.String())
}
