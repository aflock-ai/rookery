// Copyright 2025 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.

//go:build integration

// Binary-level telemetry smoke gate. Builds the real cilock binary with the
// `cilocktelemetrytest` tag (which compiles in the CILOCK_TELEMETRY_ENDPOINT_FOR_TEST
// override), points it at a local mock analytics hub, and asserts the END-USER
// behavior of the shipped binary:
//
//   - authenticated to a platform + telemetry enabled  -> exactly ONE usage POST,
//     correct Bearer header + fields, and the bearer never leaks into the body;
//   - CILOCK_NO_TELEMETRY=1 / DO_NOT_TRACK=1            -> ZERO POSTs (opt-out smoke);
//   - no platform credential (own keys / offline)       -> ZERO POSTs (off by default).
//
// It drives `cilock version` — a purely local command that always succeeds — to
// fire the root PersistentPostRun telemetry hook that EVERY command shares,
// including `cilock login`. The telemetry POST is synchronous, so by the time the
// process exits the mock has received it: fully local + deterministic, no network
// egress and no id-token, so it is safe on forked PRs.
//
//	go test -v -tags=integration ./cli/...   # from the cilock module root
package cli_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/egressguard"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockHub stands in for analytics.testifysec.com/cli/t, recording the telemetry
// POSTs the cilock binary makes so the test can assert on them.
type mockHub struct {
	mu      sync.Mutex
	hits    int
	method  string
	authHdr string
	ctype   string
	payload map[string]any
}

func newMockHub(t *testing.T) (*mockHub, string) {
	t.Helper()
	h := &mockHub{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.hits++
		h.method = r.Method
		h.authHdr = r.Header.Get("Authorization")
		h.ctype = r.Header.Get("Content-Type")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &h.payload)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return h, srv.URL
}

func (h *mockHub) hitCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hits
}

// buildCilockWithTestHook builds cilock from the module with the telemetry
// endpoint-override hook compiled in (-tags cilocktelemetrytest), so the binary
// can be pointed at a local mock hub. GOWORK=off mirrors the release build.
//
// The build is toolchain setup, so it runs outside the package's egress guard
// (egressguard.SetupEnv, #12445). ./cmd/cilock links modules this test binary
// does not (the piv signer's goscard and piv-go), and on a cold module cache,
// such as the job-private one the post-merge job uses, the guard's proxy
// refused their download (#15350).
func buildCilockWithTestHook(t *testing.T, extra ...string) string {
	t.Helper()
	cilockRoot, err := filepath.Abs("..") // .../cilock/cli -> .../cilock
	require.NoError(t, err)
	bin := filepath.Join(t.TempDir(), "cilock")
	args := append([]string{"build", "-tags", "cilocktelemetrytest"}, extra...)
	build := exec.Command("go", append(args, "-o", bin, "./cmd/cilock")...)
	build.Dir = cilockRoot
	build.Env = append(egressguard.SetupEnv(), "GOWORK=off")
	if out, buildErr := build.CombinedOutput(); buildErr != nil {
		t.Fatalf("build cilock (-tags cilocktelemetrytest): %v\n%s", buildErr, out)
	}
	return bin
}

// seedCredential writes a non-expired platform session for DefaultPlatformURL
// into homeDir via the same auth.Save the real `cilock login` uses, putting the
// binary into the authenticated state Report requires. HOME/XDG are pointed at
// homeDir so both this process (auth.Save) and the spawned binary resolve the
// same credential file on Linux and macOS.
func seedCredential(t *testing.T, homeDir string, c auth.Credential) {
	t.Helper()
	seedCredentialFor(t, homeDir, config.DefaultPlatformURL, c)
}

// seedCredentialFor is seedCredential for an explicit platform URL,
// so a smoke case can prove telemetry follows the platform the command targeted.
func seedCredentialFor(t *testing.T, homeDir, platformURL string, c auth.Credential) {
	t.Helper()
	t.Setenv("HOME", homeDir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(homeDir, ".config"))
	c.PlatformURL = platformURL
	if c.ExpiresAt.IsZero() {
		c.ExpiresAt = time.Now().Add(time.Hour)
	}
	require.NoError(t, auth.Save(c))
}

// seedAmbientMarkerFor writes the workflow-identity marker `cilock login` stores
// in keyless CI (AuthModeWorkflowOIDC, EMPTY Token) into homeDir for platformURL,
// so a smoke case can prove the shipped binary emits NOTHING in pure ambient mode.
func seedAmbientMarkerFor(t *testing.T, homeDir, platformURL string) {
	t.Helper()
	t.Setenv("HOME", homeDir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(homeDir, ".config"))
	require.NoError(t, auth.Save(auth.Credential{
		PlatformURL: platformURL,
		AuthMode:    auth.AuthModeWorkflowOIDC,
		// Token intentionally empty — the ambient marker never persists a bearer.
		ExpiresAt: time.Now().Add(time.Hour),
	}))
}

// runVersion runs `cilock version` against the mock hub from an isolated HOME.
// `version` is local-only and always succeeds, inheriting the same root
// PersistentPostRun telemetry hook as `cilock login`.
func runVersion(t *testing.T, bin, homeDir, hubURL string, extraEnv ...string) {
	t.Helper()
	cmd := exec.Command(bin, "version")
	cmd.Env = append(os.Environ(),
		"HOME="+homeDir,
		"XDG_CONFIG_HOME="+filepath.Join(homeDir, ".config"),
		"CILOCK_TELEMETRY_ENDPOINT_FOR_TEST="+hubURL,
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cilock version failed: %v\n%s", err, out)
	}
}

// TestTelemetryOffBuildSendsNothing builds cilock with the appliance recipe's
// telemetry stamp (jade/internal/release/appliance CilockTelemetryOffSymbol)
// and proves the linker applied it: with a valid hosted-platform session, the
// case TestTelemetryBinarySmoke shows emitting from an unstamped build, the
// stamped binary sends nothing (#24899).
func TestTelemetryOffBuildSendsNothing(t *testing.T) {
	bin := buildCilockWithTestHook(t, "-ldflags",
		"-X github.com/aflock-ai/rookery/cilock/internal/telemetry.disabledAtBuild=1")
	home := t.TempDir()
	seedCredential(t, home, auth.Credential{
		Token:      "smoke-bearer-jwt",
		Email:      "smoke@testifysec.com",
		TenantName: "smoke-tenant",
	})
	hub, url := newMockHub(t)

	runVersion(t, bin, home, url)

	require.Equal(t, 0, hub.hitCount(), "a build stamped telemetry-off must send nothing")
}

// TestTelemetryBinarySmoke is the CI gate: it proves the shipped binary emits a
// usage event when authenticated + enabled, and emits NOTHING when opted out or
// unauthenticated.
func TestTelemetryBinarySmoke(t *testing.T) {
	bin := buildCilockWithTestHook(t)

	t.Run("authenticated emits one usage event", func(t *testing.T) {
		home := t.TempDir()
		seedCredential(t, home, auth.Credential{
			Token:      "smoke-bearer-jwt",
			Email:      "smoke@testifysec.com",
			TenantName: "smoke-tenant",
			TenantID:   "tid-smoke",
		})
		hub, url := newMockHub(t)

		runVersion(t, bin, home, url)

		require.Equal(t, 1, hub.hitCount(), "authenticated run must POST exactly one telemetry event")
		assert.Equal(t, http.MethodPost, hub.method)
		assert.Equal(t, "application/json", hub.ctype)
		assert.Equal(t, "Bearer smoke-bearer-jwt", hub.authHdr, "platform session JWT must be the bearer")

		p := hub.payload
		require.NotNil(t, p)
		assert.Equal(t, "version", p["command"])
		assert.Equal(t, "success", p["outcome"])
		assert.Equal(t, runtime.GOOS, p["os"])
		assert.Equal(t, runtime.GOARCH, p["arch"])
		assert.Equal(t, "smoke@testifysec.com", p["user_ref"], "email is the cross-property identity join key")
		assert.Equal(t, "smoke-tenant", p["account"])
		_, hasVersion := p["cli_version"]
		assert.True(t, hasVersion, "payload must carry cli_version")

		// Redaction invariant: the platform bearer must never appear in the body.
		for k, v := range p {
			if s, ok := v.(string); ok {
				assert.NotContains(t, s, "smoke-bearer-jwt", "token leaked into body field %q", k)
			}
		}
	})

	t.Run("CILOCK_NO_TELEMETRY suppresses telemetry", func(t *testing.T) {
		home := t.TempDir()
		seedCredential(t, home, auth.Credential{Token: "jwt", Email: "x@y.com", TenantName: "t"})
		hub, url := newMockHub(t)

		runVersion(t, bin, home, url, "CILOCK_NO_TELEMETRY=1")

		assert.Equal(t, 0, hub.hitCount(), "CILOCK_NO_TELEMETRY=1 must suppress all telemetry")
	})

	t.Run("DO_NOT_TRACK suppresses telemetry", func(t *testing.T) {
		home := t.TempDir()
		seedCredential(t, home, auth.Credential{Token: "jwt", Email: "x@y.com", TenantName: "t"})
		hub, url := newMockHub(t)

		runVersion(t, bin, home, url, "DO_NOT_TRACK=1")

		assert.Equal(t, 0, hub.hitCount(), "DO_NOT_TRACK=1 must suppress all telemetry")
	})

	t.Run("unauthenticated emits nothing", func(t *testing.T) {
		home := t.TempDir() // deliberately no seeded credential
		hub, url := newMockHub(t)

		runVersion(t, bin, home, url)

		assert.Equal(t, 0, hub.hitCount(), "no platform session must emit no telemetry (own-keys / off-by-default)")
	})

	// Ambient GitHub Actions OIDC (keyless CI): `cilock login` stores only a
	// workflow-identity marker with an EMPTY token, and the GHA OIDC token env
	// vars are present. cilock IS interacting with the platform, but the shipped
	// binary must emit NOTHING — the only available bearer is the raw GHA OIDC
	// token, whose claims embed repo/org/ref/sha (identifiers telemetry never
	// transmits). This is the binary-level guard for the ambient privacy invariant.
	t.Run("ambient workflow-identity emits nothing", func(t *testing.T) {
		home := t.TempDir()
		seedAmbientMarkerFor(t, home, config.DefaultPlatformURL)
		hub, url := newMockHub(t)

		runVersion(t, bin, home, url,
			"GITHUB_ACTIONS=true",
			"ACTIONS_ID_TOKEN_REQUEST_URL=https://token.actions.example/req",
			"ACTIONS_ID_TOKEN_REQUEST_TOKEN=ambient-req-token",
		)

		assert.Equal(t, 0, hub.hitCount(),
			"ambient keyless CI (workflow-identity marker, no bearer) must emit no telemetry — sending the GHA OIDC token would leak repo/org claims")
	})

	// A credential for a non-hosted platform plus CILOCK_PLATFORM_URL pointing
	// at it (as run/verify export at runtime) must emit nothing: that bearer,
	// tenant and email belong to the other platform (#24899).
	t.Run("resolved non-hosted platform sends nothing", func(t *testing.T) {
		const alternate = "https://platform.example.test"
		home := t.TempDir()
		seedCredentialFor(t, home, alternate, auth.Credential{
			Token:      "alternate-bearer",
			Email:      "ci@testifysec.com",
			TenantName: "alternate-tenant",
		})
		hub, url := newMockHub(t)

		runVersion(t, bin, home, url, "CILOCK_PLATFORM_URL="+alternate)

		require.Equal(t, 0, hub.hitCount(), "a non-hosted platform's bearer and identity must not reach the hub")
	})
}

// applianceLDFlags is the appliance recipe's cilock stamp
// (jade/internal/release/appliance CilockLDFlags, which its tests hold to
// deploy/distserver/seed-appliance.sh), spelled here because the cilock module
// cannot import jade.
const applianceLDFlags = "-X github.com/aflock-ai/rookery/cilock/internal/telemetry.disabledAtBuild=1" +
	" -X github.com/aflock-ai/rookery/cilock/internal/config.DefaultPlatformURL=" +
	" -X github.com/aflock-ai/rookery/cilock/cli.updateCheckDisabledAtBuild=1"

// TestTelemetryBinarySmokeApplianceDefaults: the cilock an appliance serves,
// with no session and no flag, contacts no host and names none of TestifySec's
// (#24907: it defaulted to platform.testifysec.com and asked cilock.dev for a
// release). Every connection it could open goes through a recording proxy, so
// the assertion is "no host", not "not ours". A run is an offline run that
// signs with the local key and succeeds.
func TestTelemetryBinarySmokeApplianceDefaults(t *testing.T) {
	// A release version stamp: an unstamped build never runs the release
	// check, so without it this test could not see that check.
	bin := buildCilockWithTestHook(t, "-ldflags", applianceLDFlags+" -X github.com/aflock-ai/rookery/cilock/cli.Version=4.11.0")

	var mu sync.Mutex
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.Host)
		mu.Unlock()
		http.Error(w, "no egress in this test", http.StatusForbidden)
	}))
	t.Cleanup(proxy.Close)

	home := t.TempDir()
	key := filepath.Join(home, "k.pem")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))

	for _, c := range []struct {
		args []string
		ok   bool
	}{
		{[]string{"version"}, true},
		{[]string{"doctor"}, false},
		{[]string{"whoami"}, false},
		{[]string{"run", "--step", "build", "-k", key, "-a", "environment", "-o", filepath.Join(home, "a.json"), "--", "true"}, true},
		{[]string{"verify", filepath.Join(home, "a.json"), "-k", key, "-p", filepath.Join(home, "absent-policy.json")}, false},
	} {
		cmd := exec.Command(bin, c.args...)
		cmd.Dir = home
		// No CILOCK_SKIP_VERSION_CHECK and no CI: the release check would run
		// in any other build.
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"), "HOME=" + home,
			"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"), "XDG_CACHE_HOME=" + filepath.Join(home, ".cache"),
			"HTTPS_PROXY=" + proxy.URL, "https_proxy=" + proxy.URL, "HTTP_PROXY=" + proxy.URL, "http_proxy=" + proxy.URL,
		}
		out, runErr := cmd.CombinedOutput()
		if c.ok {
			assert.NoError(t, runErr, "cilock %v\n%s", c.args, out)
		}
		assert.NotContains(t, string(out), "testifysec.com", "cilock %v names a TestifySec host", c.args)
	}

	mu.Lock()
	defer mu.Unlock()
	assert.Empty(t, seen, "the appliance's cilock contacted a host")
}
