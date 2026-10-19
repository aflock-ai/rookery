// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// `cilock pushgate disconnect` undoes connect (#12816): it removes the stored
// push credential under the store lock connect takes, then the push URLs
// connect set in this clone, and nothing else. Under O2 connect writes no
// credential chain, so rotation needs no machinery (a second connect replaces
// the record); what was missing was a way to delete one.

// connectWiring is one push URL connect sets in this clone's own config:
// remote.origin.pushurl or remote.pushgate.pushurl set to pushgate::<gate URL>,
// or remote.pushgate.url when connect added that remote.
type connectWiring struct {
	configKey string // as git config reports it: remote.<name>.(push)url
	value     string // the exact value, so the unset matches only it
	key       string // the store key the value names
}

// connectWiringKeys are the only config keys connect writes.
var connectWiringKeys = map[string]bool{
	"remote." + originRemoteName + ".pushurl":   true,
	"remote." + pushgateRemoteName + ".pushurl": true,
	"remote." + pushgateRemoteName + ".url":     true,
}

func pushgateDisconnectCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "disconnect [gate-repository-url]",
		Short: "Remove a stored " + pushgateDisplayName + " push credential and the push URL connect set",
		Long: `Remove what ` + "`cilock pushgate connect`" + ` set up: the push credential in cilock's
owner-only store, and the pushgate:: push URL connect wrote to this clone's
config (remote.origin.pushurl, or the ` + "`pushgate`" + ` remote). Other remotes and any
config connect did not write are left alone.

With no argument it reads the gate URL from this clone's push URLs. Pass the
gate repository URL to remove a stored credential whose clone is gone.

The store is shared by every clone on this machine, so every clone of the
repository stops pushing through the gate. The credential stays valid in
` + pushgateDisplayName + ` until it is revoked there.`,
		Example: `  cilock pushgate disconnect
  cilock pushgate disconnect https://pushgate.dev/gh/acme/api.git`,
		Args:          cobra.MaximumNArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			arg := ""
			if len(args) == 1 {
				arg = args[0]
			}
			return runPushgateDisconnect(cmd.Context(), arg, cmd.OutOrStdout())
		},
	}
}

func runPushgateDisconnect(ctx context.Context, arg string, out io.Writer) error {
	keys, wiring, err := disconnectTargets(ctx, arg)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		_, err := fmt.Fprintln(out, "This clone has no push URL connect set (pushgate::...); nothing to remove. Pass the gate repository URL to remove a stored credential.")
		return err
	}

	// The store must answer before anything changes: an unreadable store is
	// refused with the config untouched. The credential is removed LAST, so a
	// config unset that fails leaves the credential in place beside it.
	for _, key := range keys {
		if _, err := auth.LookupPushgateCredential(key); err != nil {
			return fmt.Errorf("could not read the push credential for %s: %w; nothing in this clone's config was changed", printableText(key, 300), err)
		}
	}
	if err := removeConnectWiring(ctx, out, wiring); err != nil {
		return err
	}
	storePath, _ := auth.PushgateCredentialsPath()
	for _, key := range keys {
		removed, err := auth.RemovePushgateCredential(key)
		if err != nil {
			return fmt.Errorf("this clone's push URLs are removed, but the push credential for %s could not be: %w", printableText(key, 300), err)
		}
		if removed {
			_, err = fmt.Fprintf(out, "Removed the push credential for %s from %s. Every clone of it on this machine stops pushing through %s; the credential stays valid there until it is revoked.\n", printableText(key, 300), storePath, pushgateDisplayName)
		} else {
			_, err = fmt.Fprintf(out, "No push credential is stored for %s; nothing to remove from the store.\n", printableText(key, 300))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// disconnectTargets names the store keys to remove and the wiring to unset:
// the argument's key, and only the wiring naming it, when one is given;
// otherwise every key this clone's connect wiring names. Outside a clone there
// is no wiring, and only the argument form can name a key.
func disconnectTargets(ctx context.Context, arg string) ([]string, []connectWiring, error) {
	var wiring []connectWiring
	_, repoErr := runConnectGit(ctx, "rev-parse", "--show-toplevel")
	if repoErr == nil {
		var err error
		if wiring, err = findConnectWiring(ctx); err != nil {
			return nil, nil, err
		}
	}
	if arg != "" {
		key, err := auth.PushgateCredentialKeyFromURL(strings.TrimPrefix(strings.TrimSpace(arg), pushgateURLPrefix))
		if err != nil {
			// The argument is not echoed: a URL with userinfo carries a credential.
			return nil, nil, fmt.Errorf("the argument is not a gate repository URL (https://<gate>/gh/<owner>/<repo>.git, no credential in it): %w", err)
		}
		return []string{key}, wiringFor(wiring, key), nil
	}
	if repoErr != nil {
		return nil, nil, errors.New("not inside a git checkout: run disconnect from the clone connect set up, or pass the gate repository URL")
	}
	var keys []string
	for _, w := range wiring {
		if !containsString(keys, w.key) {
			keys = append(keys, w.key)
		}
	}
	return keys, wiring, nil
}

// findConnectWiring lists the push URLs connect writes that this clone's own
// config holds. A value that is not pushgate::<gate repository URL> is not
// connect's and is never listed.
func findConnectWiring(ctx context.Context) ([]connectWiring, error) {
	all, err := runConnectGit(ctx, "config", "--local", "--null", "--get-regexp", `^remote\.(origin|pushgate)\.(push)?url$`)
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return nil, nil // git config: no key matched
		}
		return nil, fmt.Errorf("could not read this clone's git config: %w", err)
	}
	var found []connectWiring
	// --null ends each entry with NUL and puts a newline between key and value.
	for _, entry := range strings.Split(all, "\x00") {
		configKey, value, ok := strings.Cut(entry, "\n")
		if !ok || !connectWiringKeys[configKey] {
			continue
		}
		rest, ok := strings.CutPrefix(value, pushgateURLPrefix)
		if !ok {
			continue
		}
		key, err := auth.PushgateCredentialKeyFromURL(rest)
		w := connectWiring{configKey: configKey, value: value, key: key}
		// One unset-all removes every copy of a value, so a value set twice
		// is listed once: a second unset would find nothing and fail.
		if err != nil || slices.Contains(found, w) {
			continue
		}
		found = append(found, w)
	}
	return found, nil
}

func wiringFor(wiring []connectWiring, key string) []connectWiring {
	var out []connectWiring
	for _, w := range wiring {
		if w.key == key {
			out = append(out, w)
		}
	}
	return out
}

// removeConnectWiring unsets the values listed, each by its exact value, and
// nothing else: no section is removed whole, so a value another writer adds
// between the reads above and these unsets survives them (review #14031). The
// fetch refspec `git remote add` wrote goes too, also by exact value, only
// when the pushgate remote held nothing but connect's values when it was read.
// Branch settings and tracking refs are never touched.
func removeConnectWiring(ctx context.Context, out io.Writer, wiring []connectWiring) error {
	section := "remote." + pushgateRemoteName
	owned := connectOwnsPushgateSection(ctx, wiring)
	if owned {
		wiring = append(wiring, connectWiring{configKey: section + ".fetch", value: pushgateRemoteRefspec})
	}
	for _, w := range wiring {
		if _, err := runConnectGit(ctx, "config", "--local", "--fixed-value", "--unset-all", w.configKey, w.value); err != nil {
			// The value is pasted only when it is printable ASCII as stored: a
			// stripped copy would not match it, and the rest is not for a terminal.
			if printableText(w.value, len(w.value)) == w.value {
				return fmt.Errorf("%s could not be unset, so the push credential was kept: run `git config --local --fixed-value --unset-all %s %s`, then disconnect again", w.configKey, w.configKey, shellQuote(w.value))
			}
			return fmt.Errorf("%s could not be unset, so the push credential was kept: remove it with `git config --local --edit`, then disconnect again", w.configKey)
		}
		if _, err := fmt.Fprintf(out, "Removed %s %s.\n", w.configKey, printableText(w.value, 300)); err != nil {
			return err
		}
	}
	if owned {
		_, err := fmt.Fprintf(out, "Removed the %s remote connect added.\n", pushgateRemoteName)
		return err
	}
	return nil
}

// pushgateRemoteRefspec is the fetch refspec `git remote add pushgate` writes.
const pushgateRemoteRefspec = "+refs/heads/*:refs/remotes/" + pushgateRemoteName + "/*"

// connectOwnsPushgateSection: the pushgate remote has a URL among the listed
// values, its fetch refspec is exactly the one `git remote add` writes (seen,
// not assumed: review #14031 round 3), and every other entry is a listed
// value. Anything else, or a section git cannot list, means the refspec is not
// connect's alone to remove.
func connectOwnsPushgateSection(ctx context.Context, wiring []connectWiring) bool {
	all, err := runConnectGit(ctx, "config", "--local", "--null", "--get-regexp", `^remote\.`+pushgateRemoteName+`\.`)
	if err != nil {
		return false
	}
	section := "remote." + pushgateRemoteName
	refspec := section + ".fetch\n" + pushgateRemoteRefspec
	listed := map[string]bool{refspec: true}
	ownURL, sawRefspec := false, false
	for _, w := range wiring {
		listed[w.configKey+"\n"+w.value] = true
		ownURL = ownURL || w.configKey == section+".url"
	}
	for _, entry := range strings.Split(all, "\x00") {
		if entry != "" && !listed[entry] {
			return false
		}
		sawRefspec = sawRefspec || entry == refspec
	}
	return ownURL && sawRefspec
}
