// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/spf13/cobra"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// `cilock pushgate credential <op>` is git's credential helper for the
// Pushgate push credential (#11944, option A;
// docs/design/pushgate-push-credential-out-of-remote-url.md, "cilock pushgate
// credential"). `cilock pushgate connect` configures it for exactly one
// repository URL, with useHttpPath, so git hands it the path.
//
//   - get answers only when the request's protocol, host, port and path all
//     equal a stored record. Anything else, and every failure, prints nothing,
//     so git reports an ordinary authentication failure.
//   - store and erase read the request and write nothing. The only way into
//     the store is redemption; git sends erase on every 401, and a transient
//     401 must not delete a working credential.
//
// It never echoes the request and never prints the credential anywhere but
// the get answer on stdout, which only git reads.

// pushgateCredentialRequestMax bounds what the helper reads: git's request is a
// few short lines.
const pushgateCredentialRequestMax = 64 << 10

func pushgateCredentialCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "credential <get|store|erase>",
		Short: "Git credential helper for the " + pushgateDisplayName + " push credential (set up by `cilock pushgate connect`)",
		Long: "Answers git for exactly the " + pushgateDisplayName + " repository URL `cilock pushgate connect` redeemed a\n" +
			"credential for. Not meant to be run by hand: git runs it.",
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			runPushgateCredentialHelper(args[0], cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
			return nil
		},
	}
}

// runPushgateCredentialHelper never fails from git's point of view: a helper
// that cannot answer prints nothing. A store it refuses to read is reported on
// stderr, without any secret.
func runPushgateCredentialHelper(op string, in io.Reader, out, errw io.Writer) {
	req, readErr := readGitCredentialRequest(in)
	if op != "get" {
		return // store, erase, and any operation git adds later: write nothing
	}
	if readErr != nil {
		return
	}
	protocol, hostport, path := req["protocol"], req["host"], req["path"]
	if protocol == "" || hostport == "" || path == "" {
		return // no path means useHttpPath is off: never answer by host alone
	}
	// git's host is the URL's authority: parse it with the URL parser the
	// store's own keys come from, so a bracketed IPv6 host ([::1], with or
	// without a port) normalizes the same way on both sides.
	if strings.ContainsAny(hostport, "/@?#") {
		return
	}
	u, err := url.Parse("//" + hostport)
	if err != nil {
		return
	}
	key, err := auth.PushgateCredentialKey(protocol, u.Hostname(), u.Port(), path)
	if err != nil {
		return
	}
	c, err := auth.LookupPushgateCredential(key)
	if err != nil {
		msg := "the " + pushgateDisplayName + " credential store could not be read"
		if errors.Is(err, auth.ErrPushgateStoreUnsafe) {
			msg = auth.ErrPushgateStoreUnsafe.Error()
		}
		_, _ = fmt.Fprintln(errw, "cilock pushgate credential: "+msg)
		return
	}
	if c == nil || !credentialFieldSafe(c.Username) || !credentialFieldSafe(c.Password) || c.Password == "" {
		return
	}
	_, _ = fmt.Fprintf(out, "username=%s\npassword=%s\n", c.Username, c.Password)
}

// readGitCredentialRequest parses git's key=value request up to its blank
// line, end of input, or the size bound.
func readGitCredentialRequest(in io.Reader) (map[string]string, error) {
	req := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(in, pushgateCredentialRequestMax))
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("malformed credential request")
		}
		// git's array keys (capability[]=authtype, capability[]=state,
		// wwwauth[]=...) repeat by design; the HTTP transport always sends
		// them. The helper reads none of them, so they are skipped. A
		// repeated scalar key is still refused: which value wins is ambiguous.
		if strings.HasSuffix(k, "[]") {
			continue
		}
		if _, dup := req[k]; dup {
			return nil, errors.New("duplicate credential request key")
		}
		req[k] = v
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return req, nil
}

// credentialFieldSafe refuses a value that would break git's line protocol.
func credentialFieldSafe(v string) bool {
	return !strings.ContainsAny(v, "\n\r\x00")
}
