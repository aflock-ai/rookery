// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/platformauth"
)

// seedExpiredSessionAndJctlToken reproduces the machine state behind the
// 2026-10-15 resolve-binding 403s: the cilock login session has expired, so
// auth.Lookup falls through to the jctl read-through and returns a read-only
// jctl API token that lacks attestation:upload.
func seedExpiredSessionAndJctlToken(t *testing.T, platformURL string) {
	t.Helper()
	if err := auth.Save(auth.Credential{
		PlatformURL: platformURL,
		Token:       "expired-human-session",
		Email:       "cole@example.com",
		AuthMode:    auth.AuthModeBrowser,
		ExpiresAt:   time.Now().Add(-24 * time.Hour),
	}); err != nil {
		t.Fatalf("seed expired session: %v", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("home: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".jctl"), 0o700); err != nil {
		t.Fatalf("mkdir .jctl: %v", err)
	}
	cfg := "contexts:\n  prod:\n    judgeURL: " + platformURL + "\n    token: jctl-read-only-token\n" +
		"    tenant_id: " + gateTenant + "\n    product_id: " + gateProduct + "\n"
	if err := os.WriteFile(filepath.Join(home, ".jctl", "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatalf("write jctl config: %v", err)
	}
	// Precondition: the human stores really do hand back the jctl token, so a
	// green result below means the agent won, not that Lookup found nothing.
	cred, err := auth.Lookup(platformURL)
	if err != nil || cred == nil || cred.Token != "jctl-read-only-token" {
		t.Fatalf("precondition: auth.Lookup should resolve the jctl token, got cred=%v err=%v", cred != nil, err)
	}
}

// noAmbientIdentity clears the CI OIDC signals so the ambient path cannot
// supply a bearer and mask which branch answered.
func noAmbientIdentity(t *testing.T) {
	t.Helper()
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
}

// TestEnforcePlatformBinding_AgentUsesUploadTokenNeverHumanCredential: with an
// enrolled agent in effect, the bearer sent to resolve-binding is the agent's
// upload token, with no human-store selector, even when a human credential
// (here the jctl read-through behind an expired cilock session) resolves.
func TestEnforcePlatformBinding_AgentUsesUploadTokenNeverHumanCredential(t *testing.T) {
	isolateForGate(t)
	noAmbientIdentity(t)
	seedExpiredSessionAndJctlToken(t, gatePlatURL)

	var calls int
	var gotBearer, gotSelector string
	stubGateResolve(t, func(_, bearer, selector string) (platformauth.Binding, error) {
		calls++
		gotBearer, gotSelector = bearer, selector
		return platformauth.Binding{TenantID: gateTenant, TenantName: "Acme"}, nil
	})
	ro := &RunOptions{
		PlatformURL:    gatePlatURL,
		agentPrincipal: &agentPrincipal{spiffeID: "spiffe://acme/agent/a-1", uploadToken: "agent-upload-token"},
	}
	if err := ro.enforcePlatformBinding(false); err != nil {
		t.Fatalf("agent binding must succeed, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("resolve-binding calls = %d, want 1", calls)
	}
	if gotBearer != "agent-upload-token" {
		t.Fatalf("resolve-binding bearer = %q, want the agent upload token", gotBearer)
	}
	if gotSelector != "" {
		t.Fatalf("resolve-binding selector = %q, want none: a human store's product must not ride along behind the agent", gotSelector)
	}
}

// TestEnforcePlatformBinding_AgentTenantOnlyAnswerProceeds: an agent principal
// carries a tenant and no product, so resolve-binding answers it tenant-only
// (a 200 with no product_id). That verified answer is the agent's binding.
// Before the agent path existed an agent-only machine (the remote mint worker)
// never called resolve-binding at all, so refusing here would turn every
// agent mint into a failure. Only an exactly-empty product is accepted; a
// non-UUID product the platform sent still fails closed.
func TestEnforcePlatformBinding_AgentTenantOnlyAnswerProceeds(t *testing.T) {
	isolateForGate(t)
	noAmbientIdentity(t)
	stubGateResolve(t, func(string, string, string) (platformauth.Binding, error) {
		return platformauth.Binding{}, &platformauth.NoProductBoundError{TenantID: gateTenant}
	})
	ro := &RunOptions{
		PlatformURL:    gatePlatURL,
		agentPrincipal: &agentPrincipal{spiffeID: "spiffe://acme/agent/a-1", uploadToken: "agent-upload-token"},
	}
	if err := ro.enforcePlatformBinding(false); err != nil {
		t.Fatalf("a tenant-only answer for an agent must proceed, got %v", err)
	}
	rb, ok := platformconfig.ResolvedBinding(gatePlatURL)
	if !ok || rb.TenantID != gateTenant || rb.ProductID != "" {
		t.Fatalf("resolved binding = %+v (ok=%v), want tenant %s and no product", rb, ok, gateTenant)
	}

	stubGateResolve(t, func(string, string, string) (platformauth.Binding, error) {
		return platformauth.Binding{}, &platformauth.NoProductBoundError{TenantID: gateTenant, ProductID: "not-a-uuid"}
	})
	if err := ro.enforcePlatformBinding(false); err == nil {
		t.Fatal("a non-UUID product from the platform must still fail closed for an agent")
	}
}

// TestEnforcePlatformBinding_HumanTenantOnlyAnswerStillFails pins that the
// tenant-only acceptance is the agent's alone: a human session with no bound
// product keeps failing closed.
func TestEnforcePlatformBinding_HumanTenantOnlyAnswerStillFails(t *testing.T) {
	isolateForGate(t)
	noAmbientIdentity(t)
	seedExpiredSessionAndJctlToken(t, gatePlatURL)
	stubGateResolve(t, func(string, string, string) (platformauth.Binding, error) {
		return platformauth.Binding{}, &platformauth.NoProductBoundError{TenantID: gateTenant}
	})
	ro := &RunOptions{PlatformURL: gatePlatURL}
	if err := ro.enforcePlatformBinding(false); err == nil {
		t.Fatal("a human credential with no bound product must still fail the binding gate")
	}
}

// TestEnforcePlatformBinding_AgentWithoutUploadTokenFailsClosed: an agent with
// no upload token is an error, never a fall-through to the human credential
// and never a silent "unauthenticated, skip binding".
func TestEnforcePlatformBinding_AgentWithoutUploadTokenFailsClosed(t *testing.T) {
	isolateForGate(t)
	noAmbientIdentity(t)
	seedExpiredSessionAndJctlToken(t, gatePlatURL)

	stubGateResolve(t, func(_, bearer, _ string) (platformauth.Binding, error) {
		t.Fatalf("resolve-binding must not be called without an agent upload token (bearer %q)", bearer)
		return platformauth.Binding{}, nil
	})
	ro := &RunOptions{
		PlatformURL:    gatePlatURL,
		agentPrincipal: &agentPrincipal{spiffeID: "spiffe://acme/agent/a-1"},
	}
	err := ro.enforcePlatformBinding(false)
	if err == nil {
		t.Fatal("an agent with no upload token must fail the binding gate, not skip it")
	}
	if !strings.Contains(err.Error(), "spiffe://acme/agent/a-1") {
		t.Fatalf("error should name the agent principal, got %v", err)
	}
}
