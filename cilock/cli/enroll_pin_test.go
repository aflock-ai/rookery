// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
)

// A fresh enrollment must leave the platform trust pin on the credential, or
// `cilock run` on that machine never reaches ALPS-1: runPlatformAnchor reads
// pins and never adopts a network bundle (judge#13873).

func stubRealEnrollment(t *testing.T, cred auth.AgentCredential, bundle string) {
	t.Helper()
	prevB, prevA, prevD, prevP := browserEnroll, activateEnrolledAgent, discoverPlatform, pinEnrollTrust
	browserEnroll = func(string, auth.EnrollParams) (*auth.AgentCredential, error) {
		return &cred, auth.SavePendingAgent(cred)
	}
	activateEnrolledAgent = func(_ string, c auth.AgentCredential) (auth.AgentSigningIdentity, error) {
		return auth.AgentSigningIdentity{SPIFFEID: "spiffe://platform.example.com/tenant/t-1/agent/a-1"}, auth.PromotePendingAgentIf(c)
	}
	discoverPlatform = func(string) (*platformconfig.Discovery, error) {
		return &platformconfig.Discovery{Signing: &platformconfig.SigningDiscovery{TrustBundlePEM: bundle}}, nil
	}
	pinEnrollTrust = realPinEnrollTrust
	t.Cleanup(func() {
		browserEnroll, activateEnrolledAgent, discoverPlatform, pinEnrollTrust = prevB, prevA, prevD, prevP
	})
	pinEnrollEnv(t, map[string]string{}, "darwin")
}

func enrollOnce(t *testing.T, url string) error {
	t.Helper()
	cmd := EnrollAgentCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"--platform-url", url})
	return cmd.Execute()
}

func TestEnrollAgentPinsThePlatformTrustSoTheFirstRunIsALPS1(t *testing.T) {
	isolateAgentConfig(t)
	p := newGitVerifyPlatform(t)
	stubRealEnrollment(t, auth.AgentCredential{PlatformURL: p.url, TenantID: "t-1", AgentID: "a-1", RefreshCredential: "s"}, p.bundlePEM)

	require.NoError(t, enrollOnce(t, p.url))

	got, err := auth.LookupAgent(p.url)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, p.pin, got.TrustBundleSPKI, "enrollment records the SHA-256 of the bundle the platform served")
	assert.NotEmpty(t, runPlatformAnchor(p.url), "a clean home that just enrolled reaches ALPS-1 on its first run")
}

func TestEnrollAgentRefusesAndDiscardsWhenTheBundleDisagreesWithAStoredPin(t *testing.T) {
	isolateAgentConfig(t)
	p := newGitVerifyPlatform(t)
	// A human session on this machine already pinned a different bundle.
	require.NoError(t, auth.Save(auth.Credential{PlatformURL: p.url, Token: "test-only", AuthMode: auth.AuthModeBrowser, ExpiresAt: time.Now().Add(time.Hour), TrustBundleSPKI: "00ff"}))
	stubRealEnrollment(t, auth.AgentCredential{PlatformURL: p.url, TenantID: "t-1", AgentID: "a-1", RefreshCredential: "s"}, p.bundlePEM)

	err := enrollOnce(t, p.url)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trust changed")
	active, _ := auth.LookupAgent(p.url)
	assert.Nil(t, active, "nothing was activated")
	pending, _ := auth.LookupPendingAgent(p.url)
	assert.Nil(t, pending, "the refused credential is discarded so a later run cannot redeem it")
}

func TestEnrollAgentRefusesWhenDiscoveryFails(t *testing.T) {
	isolateAgentConfig(t)
	p := newGitVerifyPlatform(t)
	stubRealEnrollment(t, auth.AgentCredential{PlatformURL: p.url, TenantID: "t-1", AgentID: "a-1", RefreshCredential: "s"}, p.bundlePEM)
	discoverPlatform = func(string) (*platformconfig.Discovery, error) { return nil, errors.New("down") }

	require.Error(t, enrollOnce(t, p.url), "no pin means no ALPS-1; enrollment must not claim success without one")
	active, _ := auth.LookupAgent(p.url)
	assert.Nil(t, active)
}
