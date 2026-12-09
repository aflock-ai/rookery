// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"context"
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
	prevB, prevDE, prevA, prevD, prevP := browserEnroll, deviceEnroll, activateEnrolledAgent, discoverPlatform, pinEnrollTrust
	// Both real ceremonies store the delivered credential pending and return
	// identifiers only: the bearer never leaves auth (agentenroll.go,
	// agentenroll_device.go). A stub that returned the bearer hid judge#25165,
	// where every bearer enrollment was refused at the trust pin.
	deliver := func() (*auth.AgentCredential, error) {
		if err := auth.SavePendingAgent(cred); err != nil {
			return nil, err
		}
		out := cred
		out.RefreshCredential = ""
		return &out, nil
	}
	browserEnroll = func(string, auth.EnrollParams) (*auth.AgentCredential, error) { return deliver() }
	deviceEnroll = func(context.Context, string, auth.EnrollParams, auth.DevicePrompt) (*auth.DeviceEnrollResult, error) {
		c, err := deliver()
		if err != nil {
			return nil, err
		}
		return &auth.DeviceEnrollResult{Cred: c}, nil
	}
	// Like ActivateEnrolledAgent: read the pending entry back by ID and
	// redeem what is stored, not the identifiers the ceremony returned.
	activateEnrolledAgent = func(url string, c auth.AgentCredential) (auth.AgentSigningIdentity, error) {
		stored, err := auth.LookupAgentID(url, c.AgentID, true)
		if err != nil {
			return auth.AgentSigningIdentity{}, err
		}
		if stored == nil {
			return auth.AgentSigningIdentity{}, errors.New("nothing pending to activate")
		}
		return auth.AgentSigningIdentity{SPIFFEID: "spiffe://platform.example.com/tenant/t-1/agent/a-1"}, auth.PromotePendingAgentIf(*stored)
	}
	discoverPlatform = func(string) (*platformconfig.Discovery, error) {
		return &platformconfig.Discovery{Signing: &platformconfig.SigningDiscovery{TrustBundlePEM: bundle}}, nil
	}
	pinEnrollTrust = realPinEnrollTrust
	t.Cleanup(func() {
		browserEnroll, deviceEnroll, activateEnrolledAgent, discoverPlatform, pinEnrollTrust = prevB, prevDE, prevA, prevD, prevP
	})
	pinEnrollEnv(t, map[string]string{}, "darwin")
}

func enrollOnce(t *testing.T, url string, extra ...string) error {
	t.Helper()
	cmd := EnrollAgentCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs(append([]string{"--platform-url", url, "--tenant", victimTenant}, extra...))
	return cmd.Execute()
}

// judge#25165: `cilock enroll agent --device` for a bearer principal (no
// --device-key) on a fresh state dir was refused at the pin with "the stored
// agent credential was replaced by another command": the pin compared the
// bearer-less identifiers the ceremony returned against the stored entry.
func TestEnrollAgentDeviceFlowBearerPinsAndActivates(t *testing.T) {
	isolateAgentConfig(t)
	p := newGitVerifyPlatform(t)
	const tenant = "bb84a7e4-9ce3-434b-a0c6-d9e6e247ec16"
	stubRealEnrollment(t, auth.AgentCredential{PlatformURL: p.url, TenantID: tenant, AgentID: "a-1", RefreshCredential: "s"}, p.bundlePEM)

	require.NoError(t, enrollOnce(t, p.url, "--device", "--tenant", tenant))

	got, err := auth.LookupAgent(p.url)
	require.NoError(t, err)
	require.NotNil(t, got, "the delivered credential is active")
	assert.Equal(t, "s", got.RefreshCredential, "the stored bearer is the one activated")
	assert.Equal(t, p.pin, got.TrustBundleSPKI)
	pending, _ := auth.LookupPendingAgent(p.url)
	assert.Nil(t, pending)
}

// The pin still refuses when another ceremony replaced the pending entry
// between delivery and the pin (same agent ID, another tenant), and leaves
// that other ceremony's entry alone.
func TestEnrollAgentPinRefusesAPendingEntryAnotherCeremonyReplaced(t *testing.T) {
	isolateAgentConfig(t)
	p := newGitVerifyPlatform(t)
	cred := auth.AgentCredential{PlatformURL: p.url, TenantID: "t-1", AgentID: "a-1", RefreshCredential: "s"}
	stubRealEnrollment(t, cred, p.bundlePEM)
	inner := discoverPlatform
	discoverPlatform = func(u string) (*platformconfig.Discovery, error) {
		other := cred
		other.TenantID = "t-2"
		other.RefreshCredential = "other"
		require.NoError(t, auth.SavePendingAgent(other))
		return inner(u)
	}

	err := enrollOnce(t, p.url)
	require.ErrorIs(t, err, auth.ErrAgentCredentialReplaced)
	active, _ := auth.LookupAgent(p.url)
	assert.Nil(t, active, "nothing was activated")
	pending, _ := auth.LookupPendingAgent(p.url)
	require.NotNil(t, pending, "another ceremony's entry is left alone")
	assert.Equal(t, "other", pending.RefreshCredential)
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
	require.NoError(t, auth.Save(auth.Credential{PlatformURL: p.url, Token: "test-only", AuthMode: auth.AuthModeBrowser, TenantID: "11111111-1111-1111-1111-11111111aaaa", ExpiresAt: time.Now().Add(time.Hour), TrustBundleSPKI: "00ff"}))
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
