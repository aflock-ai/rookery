// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// warnPushTenantMismatch prints one line for each Pushgate connection of this
// clone whose tenant is not the one this run signs into, and one line for each
// connection whose tenant it cannot know.
//
// Pushgate lists evidence per tenant, so a push checked in tenant A cannot see
// evidence an agent enrolled in tenant B stored, and telling the pusher it
// exists would disclose B's data (#11995). Only the client knows both sides, so
// it says so before the run, where the warning saves a whole gate cycle. It
// never refuses: the evidence may be meant for another push.
//
// It reads only local state: the clone's push URLs and the tenant cilock's own
// store recorded when `cilock pushgate connect` redeemed each one. A push URL
// with no stored credential is not a Pushgate connection cilock made, and is
// not compared. A connection with no tenant on record (redeemed from a Pushgate
// that did not return one, or by a cilock that did not store it) and a store
// cilock cannot read are each said to be unchecked, never read as a match.
func warnPushTenantMismatch(ctx context.Context, w io.Writer, signingTenant string) {
	if signingTenant == "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	c := pushgateRemoteTenants(ctx)
	for _, tenant := range c.tenants {
		if tenant != signingTenant {
			_, _ = fmt.Fprintf(w, "warning: this run signs as an agent in tenant %s, but this clone pushes through a Pushgate connection in tenant %s; that gate cannot see this evidence, so a push it checks will be refused for missing evidence. Enroll this machine's agent in tenant %s, or push through a connection in tenant %s.\n",
				signingTenant, tenant, tenant, signingTenant)
		}
	}
	for _, key := range c.unknown {
		_, _ = fmt.Fprintf(w, "note: the Pushgate connection for %s has no tenant on record, so cilock cannot check that its gate is in this run's tenant %s; redeem a fresh setup link with `cilock pushgate connect` to record it.\n",
			key, signingTenant)
	}
	if c.unreadable {
		_, _ = fmt.Fprintf(w, "note: cilock could not read its Pushgate credential store, so it cannot check that this clone's Pushgate connections are in this run's tenant %s.\n",
			signingTenant)
	}
}

// pushgateConnections is what the clone's push URLs say about tenants.
type pushgateConnections struct {
	tenants    []string // distinct tenants recorded, sorted
	unknown    []string // credential keys recorded with no tenant, sorted
	unreadable bool     // the store could not be read for some push URL
}

// pushgateRemoteTenants reads every push URL of every remote of the current
// clone and looks each one up in cilock's Pushgate credential store.
func pushgateRemoteTenants(ctx context.Context) pushgateConnections {
	var c pushgateConnections
	names, err := runPushgateGit(ctx, "remote")
	if err != nil {
		return c
	}
	seen := map[string]bool{}
	for _, name := range strings.Fields(names) {
		if !validRemoteName(name) {
			continue
		}
		urls, err := runPushgateGit(ctx, "remote", "get-url", "--push", "--all", name)
		if err != nil {
			continue
		}
		for _, raw := range strings.Split(urls, "\n") {
			key, err := auth.PushgateCredentialKeyFromURL(stripPushgateTransport(raw))
			if err != nil {
				continue
			}
			stored, err := auth.LookupPushgateCredential(key)
			switch {
			case err != nil:
				c.unreadable = true
			case stored == nil:
			case stored.TenantID == "":
				if !seen["key:"+key] {
					seen["key:"+key] = true
					c.unknown = append(c.unknown, key)
				}
			case !seen["tenant:"+stored.TenantID]:
				seen["tenant:"+stored.TenantID] = true
				c.tenants = append(c.tenants, stored.TenantID)
			}
		}
	}
	sort.Strings(c.tenants)
	sort.Strings(c.unknown)
	return c
}
