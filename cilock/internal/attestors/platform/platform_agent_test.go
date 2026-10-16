// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package platform

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	pubplatform "github.com/aflock-ai/rookery/plugins/attestors/platform"
)

// The values the HUMAN stores hold. None of them may appear anywhere in the
// predicate of a run an enrolled agent signs (#12941).
const (
	agentPlat    = "https://platform.example.com"
	agentTenant  = "11111111-1111-4111-8111-111111111111"
	humanEmail   = "cole@example.com"
	humanTenant  = "22222222-2222-4222-8222-222222222222"
	humanProduct = "33333333-3333-4333-8333-333333333333"
	humanTName   = "Human Tenant"
	humanPName   = "Human Product"
)

// markAgent installs the in-process agent marker applyAgentCredential sets once
// the agent exchange succeeded, and clears it when the test ends.
func markAgent(t *testing.T, url string) {
	t.Helper()
	config.MarkAgentPrincipal(url)
	t.Cleanup(func() { config.MarkAgentPrincipal("") })
}

// markGateBinding installs what the run-entry gate records after resolve-binding
// answered the agent's upload token: tenant only, since an agent has no product.
func markGateBinding(t *testing.T, url, tenant string) {
	t.Helper()
	config.MarkResolvedBinding(config.ResolvedProductBinding{PlatformURL: url, TenantID: tenant})
	t.Cleanup(func() { config.MarkResolvedBinding(config.ResolvedProductBinding{}) })
}

// seedLiveSession is a live `cilock login` session naming the human.
func seedLiveSession(t *testing.T, url string) {
	t.Helper()
	if err := auth.Save(auth.Credential{
		PlatformURL: url, Token: "live-human-session", Email: humanEmail,
		TenantID: humanTenant, TenantName: humanTName, ProductID: humanProduct, ProductName: humanPName,
		AuthMode: auth.AuthModeBrowser, ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("seed live session: %v", err)
	}
	if cred, err := auth.Lookup(url); err != nil || cred == nil || cred.Email != humanEmail {
		t.Fatalf("precondition: auth.Lookup must resolve the live human session, got cred=%v err=%v", cred != nil, err)
	}
}

// seedExpiredSessionAndJctl is the #12941 machine state: the cilock session has
// expired, so auth.Lookup falls through to the jctl context and its tenant and
// product.
func seedExpiredSessionAndJctl(t *testing.T, url string) {
	t.Helper()
	if err := auth.Save(auth.Credential{
		PlatformURL: url, Token: "expired-human-session", Email: humanEmail,
		AuthMode: auth.AuthModeBrowser, ExpiresAt: time.Now().Add(-24 * time.Hour),
	}); err != nil {
		t.Fatalf("seed expired session: %v", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".jctl"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "contexts:\n  prod:\n    judgeURL: " + url + "\n    token: jctl-human-token\n" +
		"    tenant_id: " + humanTenant + "\n    product_id: " + humanProduct + "\n"
	if err := os.WriteFile(filepath.Join(home, ".jctl", "config.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if cred, err := auth.Lookup(url); err != nil || cred == nil || cred.Token != "jctl-human-token" {
		t.Fatalf("precondition: auth.Lookup must resolve the jctl token, got cred=%v err=%v", cred != nil, err)
	}
}

// seedUnreadableHumanStore leaves a human store that cannot be parsed. Any
// read of it is an error, so an agent run that still succeeds never read it.
func seedUnreadableHumanStore(t *testing.T, url string) {
	t.Helper()
	path, err := auth.StorePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.Lookup(url); err == nil {
		t.Fatal("precondition: auth.Lookup must fail on an unreadable human store")
	}
}

// humanStoreStates is every credential-store state an agent run can meet.
var humanStoreStates = map[string]func(t *testing.T, url string){
	"agent + live session":            func(t *testing.T, u string) { seedLiveSession(t, u) },
	"agent + expired session + jctl":  func(t *testing.T, u string) { seedExpiredSessionAndJctl(t, u) },
	"agent only, no human credential": func(*testing.T, string) {},
	"agent + unreadable human store":  func(t *testing.T, u string) { seedUnreadableHumanStore(t, u) },
}

func agentRunEnv(t *testing.T) {
	t.Helper()
	isolateCreds(t)
	t.Setenv(PlatformURLEnv, agentPlat)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
}

// assertNoHumanValue fails if any value from the human stores reached the
// attestor, in any field, the subjects included.
func assertNoHumanValue(t *testing.T, a *pubplatform.Attestor) {
	t.Helper()
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{humanEmail, humanTenant, humanProduct, humanTName, humanPName} {
		if strings.Contains(string(raw), v) {
			t.Fatalf("the human store's %q reached an agent-signed predicate: %s", v, raw)
		}
	}
	for k := range a.Subjects() {
		if strings.Contains(k, humanTenant) || strings.Contains(k, humanProduct) {
			t.Fatalf("subject %q names the human's tenant or product", k)
		}
	}
}

// TestAgentRunBindsTheGateTenantNeverTheHuman: with an agent in effect and the
// gate's tenant-only answer recorded, every human-store state yields the same
// predicate: the agent's tenant, no email, no product.
func TestAgentRunBindsTheGateTenantNeverTheHuman(t *testing.T) {
	for name, seed := range humanStoreStates {
		t.Run(name, func(t *testing.T) {
			agentRunEnv(t)
			seed(t, agentPlat)
			markAgent(t, agentPlat)
			markGateBinding(t, agentPlat, agentTenant)

			a := New()
			if err := a.Attest(nil); err != nil {
				t.Fatalf("agent run with a gate binding must bind, got %v", err)
			}
			assertNoHumanValue(t, a)
			if a.PlatformURL != agentPlat || a.TenantID != agentTenant {
				t.Fatalf("binding = %s / %s, want %s / %s", a.PlatformURL, a.TenantID, agentPlat, agentTenant)
			}
			if a.Email != "" || a.ProductID != "" || a.WorkflowIdentity {
				t.Fatalf("an agent binding carries no email, product or workflow identity, got %+v", a)
			}
			subs := a.Subjects()
			if len(subs) != 1 {
				t.Fatalf("subjects = %v, want the agent's tenant only", subs)
			}
			if _, ok := subs["testifysec-tenant:"+agentTenant]; !ok {
				t.Fatalf("subjects = %v, want testifysec-tenant:%s", subs, agentTenant)
			}
		})
	}
}

// TestAgentRunWithoutGateBindingSkipsNeverFallsThrough: no binding from the
// gate (--no-product-binding, or an unreachable endpoint) is a soft skip. It is
// never a fall-through to the human stores.
func TestAgentRunWithoutGateBindingSkipsNeverFallsThrough(t *testing.T) {
	for name, seed := range humanStoreStates {
		t.Run(name, func(t *testing.T) {
			agentRunEnv(t)
			seed(t, agentPlat)
			markAgent(t, agentPlat)

			a := New()
			err := a.Attest(nil)
			var soft attestation.SoftError
			if !errors.As(err, &soft) {
				t.Fatalf("want a soft skip, got %v", err)
			}
			assertNoHumanValue(t, a)
			if a.PlatformURL != "" || a.TenantID != "" {
				t.Fatalf("a skipped attestor binds nothing, got %+v", a)
			}
		})
	}
}

// TestAgentMarkerForAnotherPlatformNeverReadsHumanStores: the run's agent signs
// for platform A and the attestor is pointed at B. It must not emit A's tenant
// for B, and an agent run must not fall back to B's human session either.
func TestAgentMarkerForAnotherPlatformNeverReadsHumanStores(t *testing.T) {
	agentRunEnv(t)
	other := "https://other.example.com"
	t.Setenv(PlatformURLEnv, other)
	seedLiveSession(t, other)
	markAgent(t, agentPlat)
	markGateBinding(t, agentPlat, agentTenant)

	a := New()
	err := a.Attest(nil)
	var soft attestation.SoftError
	if !errors.As(err, &soft) {
		t.Fatalf("want a soft skip, got %v", err)
	}
	assertNoHumanValue(t, a)
	if a.TenantID != "" {
		t.Fatalf("the agent's tenant for %s must not be emitted for %s", agentPlat, other)
	}
}

// TestNoAgentMarkerKeepsTheHumanBinding is the control. CILOCK_PLATFORM_URL
// alone is not an agent marker, so a human run binds the human session exactly
// as before.
func TestNoAgentMarkerKeepsTheHumanBinding(t *testing.T) {
	agentRunEnv(t)
	seedLiveSession(t, agentPlat)
	markGateBinding(t, agentPlat, agentTenant)

	a := New()
	if err := a.Attest(nil); err != nil {
		t.Fatalf("human run must bind, got %v", err)
	}
	if a.Email != humanEmail || a.TenantID != humanTenant || a.ProductID != humanProduct {
		t.Fatalf("human binding changed: %+v", a)
	}
}
