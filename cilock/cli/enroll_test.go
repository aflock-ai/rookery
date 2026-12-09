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

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// `cilock enroll agent` is the validator of the whole agent-identity path: a
// human approves in the browser, the platform mints, the credential lands in
// the store, and — new — the command REDEEMS it before it claims success. The
// ceremony itself is stubbed here (it needs a browser); what these tests pin
// is what the command does with its outcome.

func stubEnrollCeremony(t *testing.T, cred *auth.AgentCredential, ceremonyErr error) *auth.EnrollParams {
	t.Helper()
	var got auth.EnrollParams
	prev := browserEnroll
	browserEnroll = func(_ string, p auth.EnrollParams) (*auth.AgentCredential, error) {
		got = p
		return cred, ceremonyErr
	}
	t.Cleanup(func() { browserEnroll = prev })
	stubEnrollPin(t)
	pinEnrollEnv(t, map[string]string{}, "darwin")
	return &got
}

// pinEnrollEnv fixes what useDeviceFlow reads, so the flow a test drives does
// not depend on whether its runner is an SSH session with no display.
func pinEnrollEnv(t *testing.T, env map[string]string, goos string) {
	t.Helper()
	prevEnv, prevOS := enrollGetenv, enrollGOOS
	enrollGetenv = func(k string) string { return env[k] }
	enrollGOOS = goos
	t.Cleanup(func() { enrollGetenv, enrollGOOS = prevEnv, prevOS })
}

// stubEnrollPin keeps ceremony-ordering tests off the network: the pin has its
// own tests in enroll_pin_test.go.
func stubEnrollPin(t *testing.T) {
	t.Helper()
	prev := pinEnrollTrust
	pinEnrollTrust = func(string, auth.AgentCredential) error { return nil }
	t.Cleanup(func() { pinEnrollTrust = prev })
}

func stubDeviceCeremony(t *testing.T, res *auth.DeviceEnrollResult, ceremonyErr error) *auth.EnrollParams {
	t.Helper()
	stubEnrollPin(t)
	var got auth.EnrollParams
	prev := deviceEnroll
	deviceEnroll = func(_ context.Context, _ string, p auth.EnrollParams, prompt auth.DevicePrompt) (*auth.DeviceEnrollResult, error) {
		got = p
		prompt("WXYZ-2345", "https://platform.example.com/auth/agent-enroll", "https://platform.example.com/auth/agent-enroll?user_code=WXYZ-2345")
		return res, ceremonyErr
	}
	t.Cleanup(func() { deviceEnroll = prev })
	return &got
}

func TestUseDeviceFlow(t *testing.T) {
	cases := []struct {
		name           string
		env            map[string]string
		goos           string
		changed, value bool
		want           bool
	}{
		{name: "mac desktop keeps the loopback", goos: "darwin", want: false},
		{name: "linux desktop keeps the loopback", env: map[string]string{"DISPLAY": ":0"}, goos: "linux", want: false},
		{name: "wayland desktop keeps the loopback", env: map[string]string{"WAYLAND_DISPLAY": "wayland-0"}, goos: "linux", want: false},
		{name: "linux with no display", goos: "linux", want: true},
		{name: "freebsd with no display", goos: "freebsd", want: true},
		{name: "BROWSER=none", env: map[string]string{"BROWSER": "none"}, goos: "darwin", want: true},
		{name: "ssh session on a mac", env: map[string]string{"SSH_CONNECTION": "100.1.1.1 5 100.1.1.2 22"}, goos: "darwin", want: true},
		{name: "ssh tty with X forwarding", env: map[string]string{"SSH_TTY": "/dev/ttys001", "DISPLAY": "localhost:10"}, goos: "linux", want: true},
		{name: "--device=false beats ssh", env: map[string]string{"SSH_CONNECTION": "x"}, goos: "linux", changed: true, value: false, want: false},
		{name: "--device beats a desktop", goos: "darwin", changed: true, value: true, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			getenv := func(k string) string { return tc.env[k] }
			assert.Equal(t, tc.want, useDeviceFlow(getenv, tc.goos, tc.changed, tc.value))
		})
	}
}

func TestEnrollAgentDeviceFlowPrintsTheCodeAndWhoApproved(t *testing.T) {
	isolateAgentConfig(t)
	pinEnrollEnv(t, map[string]string{"SSH_CONNECTION": "x"}, "linux")
	params := stubDeviceCeremony(t, &auth.DeviceEnrollResult{
		Cred:       &auth.AgentCredential{PlatformURL: "https://platform.example.com", TenantID: "t-1", AgentID: "a-1"},
		TenantName: "Acme", ApproverEmail: "human@example.com",
	}, nil)
	calls := stubActivation(t, nil)

	var out bytes.Buffer
	cmd := EnrollAgentCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--platform-url", "https://platform.example.com", "--tenant", "11111111-1111-1111-1111-11111111AAAA", "--repo", "o/r"})
	require.NoError(t, cmd.Execute())

	assert.Equal(t, "11111111-1111-1111-1111-11111111aaaa", params.Tenant)
	assert.Equal(t, "o/r", params.Repo)
	assert.Equal(t, 1, *calls, "the device flow activates before claiming success, like the loopback")
	assert.Contains(t, out.String(), "To enroll this agent, open https://platform.example.com/auth/agent-enroll on any device and enter the code:\n\n    WXYZ-2345\n\n")
	assert.Contains(t, out.String(), "  tenant name: Acme\n")
	assert.Contains(t, out.String(), "  approved by: human@example.com\n")
}

// #15966: --tenant reaches the loopback ceremony, lower-cased, with no --device.
func TestEnrollAgentLoopbackCarriesTheTenant(t *testing.T) {
	isolateAgentConfig(t)
	params := stubEnrollCeremony(t, &auth.AgentCredential{
		PlatformURL: "https://platform.example.com", TenantID: "11111111-1111-1111-1111-11111111aaaa", AgentID: "a-1",
	}, nil)
	stubDeviceCeremony(t, nil, errors.New("the device flow must not run"))
	stubActivation(t, nil)

	cmd := EnrollAgentCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"--platform-url", "https://platform.example.com", "--tenant", "11111111-1111-1111-1111-11111111AAAA"})
	require.NoError(t, cmd.Execute())
	assert.Equal(t, "11111111-1111-1111-1111-11111111aaaa", params.Tenant)
}

func TestEnrollAgentTenantMustBeAUUID(t *testing.T) {
	isolateAgentConfig(t)
	stubEnrollCeremony(t, nil, errors.New("the loopback must not run"))
	stubDeviceCeremony(t, nil, errors.New("the device flow must not run"))

	cmd := EnrollAgentCmd()
	cmd.SetArgs([]string{"--platform-url", "https://platform.example.com", "--device", "--tenant", "acme"})
	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a tenant UUID")
}

func stubActivation(t *testing.T, err error) *int {
	t.Helper()
	calls := 0
	prev := activateEnrolledAgent
	activateEnrolledAgent = func(string, auth.AgentCredential) (auth.AgentSigningIdentity, error) {
		calls++
		return auth.AgentSigningIdentity{SPIFFEID: "spiffe://platform.example.com/tenant/t-1/agent/a-1"}, err
	}
	t.Cleanup(func() { activateEnrolledAgent = prev })
	return &calls
}

// One spelling: the deprecated, hidden `cilock agent enroll` alias is gone,
// so `cilock agent` has no enroll child to find.
func TestEnrollAgentIsTheOnlySpelling(t *testing.T) {
	root := New()
	enroll, _, err := root.Find([]string{"enroll", "agent"})
	require.NoError(t, err)
	assert.Equal(t, "agent", enroll.Name())
	assert.False(t, enroll.Hidden)

	agent, _, err := root.Find([]string{"agent"})
	require.NoError(t, err)
	for _, c := range agent.Commands() {
		assert.NotEqual(t, cmdEnroll, c.Name(), "cilock agent enroll was removed; cilock enroll agent is the command")
	}
}

func TestEnrollAgentPassesTheTTLAndActivatesBeforeReportingSuccess(t *testing.T) {
	isolateAgentConfig(t)
	expires := time.Now().Add(90 * time.Minute)
	params := stubEnrollCeremony(t, &auth.AgentCredential{
		PlatformURL: "https://platform.example.com", TenantID: "t-1", AgentID: "a-1", ExpiresAt: expires,
	}, nil)
	calls := stubActivation(t, nil)

	var out bytes.Buffer
	cmd := EnrollAgentCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--tenant", victimTenant, "--platform-url", "https://platform.example.com", "--ttl", "90m"})
	require.NoError(t, cmd.Execute())

	assert.Equal(t, 90*time.Minute, params.TTL, "--ttl reaches the ceremony as the page hint")
	assert.Equal(t, 1, *calls, "success is claimed only after the platform redeemed the credential")
	assert.Contains(t, out.String(), "a-1")
	assert.Contains(t, out.String(), "spiffe://platform.example.com/tenant/t-1/agent/a-1", "the identity reported is the one the platform redeemed")
	assert.Contains(t, out.String(), "expires", "the operator is told the identity is time-bound")
	assert.Contains(t, out.String(), expires.Local().Format("2006-01-02 15:04"))
}

func TestEnrollAgentFailsWhenActivationIsRefused(t *testing.T) {
	stubEnrollCeremony(t, &auth.AgentCredential{
		PlatformURL: "https://platform.example.com", TenantID: "t-1", AgentID: "a-1",
	}, nil)
	stubActivation(t, errors.New("the agent principal was not activated"))

	var out bytes.Buffer
	cmd := EnrollAgentCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--tenant", victimTenant, "--platform-url", "https://platform.example.com"})
	err := cmd.Execute()
	require.Error(t, err, "a ceremony whose credential the platform will not redeem is not an enrollment")
	assert.Contains(t, err.Error(), "not activated")
	assert.NotContains(t, out.String(), "Enrolled", "no success line for a principal that cannot sign")
}

func TestEnrollAgentRefusesATTLThePlatformWouldReject(t *testing.T) {
	params := stubEnrollCeremony(t, nil, nil)
	calls := stubActivation(t, nil)
	for _, ttl := range []string{"5m", "8d", "0s", "-1h"} {
		cmd := EnrollAgentCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetArgs([]string{"--tenant", victimTenant, "--platform-url", "https://platform.example.com", "--ttl", ttl})
		err := cmd.Execute()
		require.Error(t, err, "ttl=%s", ttl)
		assert.Contains(t, err.Error(), "--ttl", "ttl=%s: the refusal names the flag", ttl)
	}
	assert.Zero(t, params.TTL, "no ceremony was started for a TTL the platform would refuse")
	assert.Zero(t, *calls)
}

func TestEnrollAgentNeverTouchesTheActiveCredentialBeforeRedemption(t *testing.T) {
	// The ceremony delivers PENDING; the command never reads, replaces, or
	// restores the active credential itself. A refused or stalled redemption
	// leaves the identity that was working exactly as it was.
	isolateAgentConfig(t)
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{
		PlatformURL: "https://platform.example.com", TenantID: "t-1", AgentID: "a-old", RefreshCredential: "old-secret",
	}))
	stubEnrollCeremony(t, &auth.AgentCredential{PlatformURL: "https://platform.example.com", TenantID: "t-1", AgentID: "a-new"}, nil)
	var expected auth.AgentCredential
	prev := activateEnrolledAgent
	activateEnrolledAgent = func(_ string, exp auth.AgentCredential) (auth.AgentSigningIdentity, error) {
		expected = exp
		return auth.AgentSigningIdentity{}, errors.New("the platform did not answer")
	}
	t.Cleanup(func() { activateEnrolledAgent = prev })

	cmd := EnrollAgentCmd()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"--tenant", victimTenant, "--platform-url", "https://platform.example.com"})
	require.Error(t, cmd.Execute())
	assert.Equal(t, "a-new", expected.AgentID, "activation is told which principal THIS ceremony minted")
	active, err := auth.LookupAgent("https://platform.example.com")
	require.NoError(t, err)
	require.NotNil(t, active)
	assert.Equal(t, "a-old", active.AgentID, "still the identity this machine signs with")
}

func TestAgentStatusReportsExpiry(t *testing.T) {
	isolateAgentConfig(t)
	expires := time.Now().Add(2 * time.Hour)
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{
		PlatformURL: "https://platform.example.com", TenantID: "t-1", AgentID: "a-1",
		RefreshCredential: "s3cret", ExpiresAt: expires,
	}))
	var out bytes.Buffer
	cmd := AgentStatusCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--platform-url", "https://platform.example.com"})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), "expires")
	assert.Contains(t, out.String(), expires.Local().Format("2006-01-02 15:04"))
	assert.NotContains(t, out.String(), "s3cret")

	// And once past the ceiling, status says so instead of claiming an identity
	// that does not sign — and EXITS NON-ZERO, so a script can gate on a dead
	// identity without parsing prose (the `cilock doctor` pattern: the human
	// report on stdout, a terse rollup error for the exit code).
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{
		PlatformURL: "https://platform.example.com", TenantID: "t-1", AgentID: "a-1",
		RefreshCredential: "s3cret", ExpiresAt: time.Now().Add(-time.Minute),
	}))
	out.Reset()
	cmd = AgentStatusCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--platform-url", "https://platform.example.com"})
	require.Error(t, cmd.Execute(), "an expired identity must set a non-zero exit code")
	assert.Contains(t, out.String(), "EXPIRED")
	assert.Contains(t, out.String(), "cilock enroll agent")
	assert.Contains(t, out.String(), "cilock agent logout",
		"the operator's other way out: sign as their own session, chosen by them and never taken silently")
	assert.NotContains(t, out.String(), "s3cret")
}

// Enroll prints the scope the redemption recorded, read back from the store,
// so enroll and status share one source and cannot disagree.
func TestEnrollAgentPrintsTheScopeTheRedemptionRecorded(t *testing.T) {
	isolateAgentConfig(t)
	const platform = "https://platform.example.com"
	stubEnrollCeremony(t, &auth.AgentCredential{PlatformURL: platform, TenantID: "t-1", AgentID: "a-1"}, nil)
	prev := activateEnrolledAgent
	activateEnrolledAgent = func(string, auth.AgentCredential) (auth.AgentSigningIdentity, error) {
		err := auth.SaveAgent(auth.AgentCredential{PlatformURL: platform, TenantID: "t-1", AgentID: "a-1", RefreshCredential: "s", TrustDomain: "platform.example.com",
			Scope: &auth.AgentScope{Mode: "listed", Repositories: []auth.ScopedRepository{{ID: "1379794283"}}, AnsweredAt: time.Now()}})
		return auth.AgentSigningIdentity{SPIFFEID: "spiffe://platform.example.com/tenant/t-1/agent/a-1"}, err
	}
	t.Cleanup(func() { activateEnrolledAgent = prev })

	var out bytes.Buffer
	cmd := EnrollAgentCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--tenant", victimTenant, "--platform-url", platform})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), "scope:  listed, as answered")
	assert.Contains(t, out.String(), "repository 1379794283")
}

// A store that now holds ANOTHER principal (a concurrent ceremony) is not this
// enrollment's scope; enroll prints unknown rather than someone else's list.
func TestEnrollAgentNeverPrintsAnotherPrincipalsScope(t *testing.T) {
	isolateAgentConfig(t)
	const platform = "https://platform.example.com"
	stubEnrollCeremony(t, &auth.AgentCredential{PlatformURL: platform, TenantID: "t-1", AgentID: "a-1"}, nil)
	prev := activateEnrolledAgent
	activateEnrolledAgent = func(string, auth.AgentCredential) (auth.AgentSigningIdentity, error) {
		err := auth.SaveAgent(auth.AgentCredential{PlatformURL: platform, TenantID: "t-1", AgentID: "a-other", RefreshCredential: "s",
			Scope: &auth.AgentScope{Mode: "all", AnsweredAt: time.Now()}})
		return auth.AgentSigningIdentity{SPIFFEID: "spiffe://platform.example.com/tenant/t-1/agent/a-1"}, err
	}
	t.Cleanup(func() { activateEnrolledAgent = prev })

	var out bytes.Buffer
	cmd := EnrollAgentCmd()
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--tenant", victimTenant, "--platform-url", platform})
	require.NoError(t, cmd.Execute())
	assert.Contains(t, out.String(), "scope:  unknown")
	assert.NotContains(t, out.String(), "all repositories")
}
