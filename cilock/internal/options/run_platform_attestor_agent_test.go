// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/platformauth"
)

// TestAgentRunMarksTheAgentForThePlatformAttestor is the wiring half of #12941
// site 1 (the attestor half is internal/attestors/platform/platform_agent_test.go;
// this package must not import that attestor, see
// TestPlatformDefault_DroppedWhenAttestorUnregistered). An enrolled agent signs,
// the cilock session has expired and the jctl context names the human's tenant
// and product. Resolution must record the in-process agent marker for the
// platform, and the gate must record the agent's tenant-only answer, which is
// exactly what the attestor binds from. A later human resolution in the same
// process clears the marker.
func TestAgentRunMarksTheAgentForThePlatformAttestor(t *testing.T) {
	const agentTenant = "44444444-4444-4444-8444-444444444444"
	isolateForGate(t)
	noAmbientIdentity(t)
	t.Setenv(platformURLEnv, "")
	t.Cleanup(func() { platformconfig.MarkAgentPrincipal("") })

	srv := agentExchangeServer(t)
	seedExpiredSessionAndJctlToken(t, srv.URL)
	seedAgent(t, srv.URL)

	cmd, ro := newRunCmd(t)
	if err := cmd.ParseFlags([]string{"--platform-url", srv.URL}); err != nil {
		t.Fatal(err)
	}
	ro.ResolvePlatformDefaults(cmd)
	if err := ro.AgentIdentityError(); err != nil {
		t.Fatalf("agent path failed: %v", err)
	}
	bound := auth.NormalizeURL(srv.URL)
	if got, ok := platformconfig.AgentPrincipal(); !ok || got != bound {
		t.Fatalf("agent marker = %q (set=%v), want %q", got, ok, bound)
	}

	stubGateResolve(t, func(_, bearer, _ string) (platformauth.Binding, error) {
		if bearer != "test-upload-bearer" {
			t.Fatalf("resolve-binding bearer = %q, want the agent upload token", bearer)
		}
		return platformauth.Binding{}, &platformauth.NoProductBoundError{TenantID: agentTenant}
	})
	if err := ro.enforcePlatformBinding(false); err != nil {
		t.Fatalf("agent binding: %v", err)
	}
	rb, ok := platformconfig.ResolvedBinding(bound)
	if !ok || rb.TenantID != agentTenant || rb.ProductID != "" {
		t.Fatalf("gate binding = %+v (ok=%v), want the agent's tenant %s and no product (the jctl tenant is %s)", rb, ok, agentTenant, gateTenant)
	}

	// A human run in the same process must not inherit the agent marker.
	isolateForGate(t)
	seedHumanSession(t, srv.URL)
	cmd2, ro2 := newRunCmd(t)
	if err := cmd2.ParseFlags([]string{"--platform-url", srv.URL}); err != nil {
		t.Fatal(err)
	}
	ro2.ResolvePlatformDefaults(cmd2)
	if got, ok := platformconfig.AgentPrincipal(); ok {
		t.Fatalf("a human run kept the previous run's agent marker %q", got)
	}
}
