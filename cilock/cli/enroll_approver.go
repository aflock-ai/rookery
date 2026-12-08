// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/spf13/cobra"
)

// enrollSession reads this machine's login session for one enrollment.
type enrollSession func() (*auth.Credential, error)

// bindEnrollIdentity binds the tenant (bindEnrollTenant) and then the
// approver (bindEnrollApprover) of one enrollment. Both defaults come from
// ONE read of the login session (#25455): two reads could straddle a login
// or a logout and bind one person's tenant to another person's approval.
// The read happens only if a default needs it.
func bindEnrollIdentity(cmd *cobra.Command, platformURL, tenant, approver string, device bool) (string, string, error) {
	session := enrollSession(sync.OnceValues(func() (*auth.Credential, error) { return lookupEnrollSession(platformURL) }))
	bound, err := bindEnrollTenant(cmd.ErrOrStderr(), platformURL, tenant, cmd.Flags().Changed("tenant"), session)
	if err != nil {
		return "", "", err
	}
	boundApprover, err := bindEnrollApprover(cmd.ErrOrStderr(), platformURL, approver, cmd.Flags().Changed("approver"), device, session)
	if err != nil {
		return "", "", err
	}
	// The platform resolves an approver among one organization's members
	// only, and refuses a request that names an approver and no tenant.
	if boundApprover != "" && bound == "" {
		return "", "", errors.New("--approver needs --tenant (or a cilock login session for the platform): an approver is bound within one organization")
	}
	return bound, boundApprover, nil
}

// enrollUsesDeviceFlow picks the ceremony: a workload always takes the device
// flow, an explicit --device wins otherwise, and --approver takes the device
// flow because only it can bind the approver; else useDeviceFlow's defaults.
func enrollUsesDeviceFlow(getenv func(string) string, goos string, withWorkload, deviceChanged, deviceFlag, withApprover bool) bool {
	if withWorkload {
		return true
	}
	if withApprover && !deviceChanged {
		return true
	}
	return useDeviceFlow(getenv, goos, deviceChanged, deviceFlag)
}

// bindEnrollApprover returns the email of the person an enrollment is bound to
// (#25434): --approver when given, else the email of this machine's `cilock
// login` session for the platform, else "" (unbound). The binding is enforced
// on the device flow only, where cilock registers the request with the
// platform over TLS and the platform refuses a review or a delivery by anyone
// else, a member of the bound tenant included. The loopback URL is registered
// nowhere, so that flow says it binds no approver without reading the session,
// and an explicit --approver refuses. A session that cannot be read refuses, as it
// does for the tenant. flagSet is whether --approver was given at all: an
// explicitly empty value (an unset variable) refuses, never reads as unbound.
// See docs/design/planned/agent-enroll-expected-approver.md.
func bindEnrollApprover(w io.Writer, platformURL, flag string, flagSet, device bool, session enrollSession) (string, error) {
	if flagSet {
		email := strings.TrimSpace(flag)
		if local, domain, ok := strings.Cut(email, "@"); !ok || local == "" || domain == "" || strings.ContainsAny(domain, "@ ") || strings.ContainsAny(email, " <>,;") {
			return "", fmt.Errorf("--approver %q is not one email address", flag)
		}
		if !device {
			return "", errors.New("--approver is enforced on the device flow only; drop --device=false")
		}
		return email, nil
	}
	// The browser flow binds no approver, so it never reads the session for
	// one: an unreadable store does not stop an enrollment it cannot bind.
	if !device {
		_, _ = io.WriteString(w, "The browser flow does not bind who approves: anyone in the organization who may enroll agents can approve this ceremony. Pass --device, or --approver <email>, to bind it.\n\n")
		return "", nil
	}
	sess, err := session()
	if err != nil {
		return "", fmt.Errorf("read this machine's cilock login session to bind the enrollment's approver (or pass --approver): %w", err)
	}
	if sess == nil || strings.TrimSpace(sess.Email) == "" {
		_, _ = fmt.Fprintf(w, "No --approver, and no cilock login session for %s that names an email: anyone in the organization who may enroll agents can approve this ceremony. Pass --approver <email> to bind it.\n\n", auth.NormalizeURL(platformURL))
		return "", nil
	}
	email := strings.TrimSpace(sess.Email)
	_, _ = fmt.Fprintf(w, "Bound to approver %s, the person of your cilock login session for %s: an approval by anyone else is refused. Pass --approver to name another.\n\n", email, auth.NormalizeURL(platformURL))
	return email, nil
}
