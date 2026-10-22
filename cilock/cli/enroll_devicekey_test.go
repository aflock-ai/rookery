// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/google/go-tpm/tpm2/transport/tcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// `cilock enroll agent --device --device-key tpm` (#12008, T6b-2). The TPM and
// the ceremony are stubbed; what is pinned is what the command refuses, what
// it hands the ceremony, and that it activates with the same key within the
// platform's window.

type deviceKeyStubs struct {
	created, discarded, closed int
	custody                    string
	signer                     crypto.Signer
	activated                  *auth.AgentCredential
	closedBeforeActivation     bool
}

func stubDeviceKey(t *testing.T, activateErr error) *deviceKeyStubs {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	s := &deviceKeyStubs{signer: k}
	prevCreate, prevActivate, prevOpener := createDeviceKey, activateEnrolledAgent, auth.AgentDeviceKeyOpener
	createDeviceKey = func(custody, _ string) (*deviceKeyHandle, error) {
		s.custody = custody
		s.created++
		return &deviceKeyHandle{signer: k, close: func() { s.closed++ }, discard: func() { s.discarded++ }}, nil
	}
	activateEnrolledAgent = func(_ string, c auth.AgentCredential) (auth.AgentSigningIdentity, error) {
		s.activated = &c
		s.closedBeforeActivation = s.closed == 1
		return auth.AgentSigningIdentity{SPIFFEID: "spiffe://p.example.com/tenant/t-1/agent/a-1"}, activateErr
	}
	t.Cleanup(func() {
		createDeviceKey, activateEnrolledAgent, auth.AgentDeviceKeyOpener = prevCreate, prevActivate, prevOpener
	})
	return s
}

func runDeviceKeyEnroll(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := EnrollAgentCmd()
	cmd.SetOut(&out)
	cmd.SetArgs(append([]string{"--platform-url", "https://platform.example.com"}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func TestEnrollDeviceKeyRegistersTheTPMKeyAndActivatesWithIt(t *testing.T) {
	isolateAgentConfig(t)
	pinEnrollEnv(t, map[string]string{}, "darwin") // a desktop: --device-key still takes the device flow
	keys := stubDeviceKey(t, nil)
	params := stubDeviceCeremony(t, &auth.DeviceEnrollResult{Cred: &auth.AgentCredential{
		PlatformURL: "https://platform.example.com", TenantID: "t-1", AgentID: "a-1", CredentialKind: auth.CredentialKindDeviceKey, DeviceKeyThumbprint: "th",
	}}, nil)

	out, err := runDeviceKeyEnroll(t, "--device-key", "tpm", "--ttl", "8760h")
	require.NoError(t, err)
	require.NotNil(t, params.DeviceKey)
	assert.Equal(t, "tpm", params.DeviceKey.Custody)
	assert.Equal(t, "tpm", keys.custody)
	assert.Equal(t, keys.signer, params.DeviceKey.Signer)
	assert.Equal(t, 365*24*time.Hour, params.TTL)
	require.NotNil(t, keys.activated, "the delivered principal is activated before success is claimed")
	assert.True(t, keys.activated.IsDeviceBound())
	assert.True(t, keys.closedBeforeActivation, "activation reopens the key through the exchange's opener")
	assert.Equal(t, 1, keys.closed)
	assert.Zero(t, keys.discarded)
	assert.Contains(t, out, "spiffe://p.example.com/tenant/t-1/agent/a-1")
}

// --device-key secure_enclave runs the same ceremony with the Enclave key:
// custody secure_enclave reaches the platform, which records it claimed.
func TestEnrollDeviceKeySecureEnclaveRegistersTheEnclaveCustody(t *testing.T) {
	isolateAgentConfig(t)
	pinEnrollEnv(t, map[string]string{}, "darwin")
	stubEnclaveReady(t, nil)
	keys := stubDeviceKey(t, nil)
	params := stubDeviceCeremony(t, &auth.DeviceEnrollResult{Cred: &auth.AgentCredential{
		PlatformURL: "https://platform.example.com", TenantID: "t-1", AgentID: "a-1", CredentialKind: auth.CredentialKindDeviceKey, DeviceKeyThumbprint: "th",
	}}, nil)

	_, err := runDeviceKeyEnroll(t, "--device-key", "secure_enclave", "--ttl", "8760h")
	require.NoError(t, err)
	assert.Equal(t, "secure_enclave", keys.custody, "the key is made in the Enclave")
	require.NotNil(t, params.DeviceKey)
	assert.Equal(t, "secure_enclave", params.DeviceKey.Custody)
	assert.Equal(t, keys.signer, params.DeviceKey.Signer)
	require.NotNil(t, keys.activated)
	assert.Equal(t, 1, keys.closed)
}

func stubEnclaveReady(t *testing.T, err error) {
	t.Helper()
	prev := enclaveReady
	enclaveReady = func() error { return err }
	t.Cleanup(func() { enclaveReady = prev })
}

// The opener reads the custody the store records and refuses one it cannot
// open by name, rather than handing the file to the wrong backend.
func TestOpenAgentDeviceKeyRefusesACustodyItCannotOpen(t *testing.T) {
	isolateAgentConfig(t)
	storePath, err := auth.AgentStorePath()
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(storePath), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(storePath), agentdevicekey.FileName), []byte(`{"version":1,"custody":"yubikey"}`), 0o600))
	_, _, err = openAgentDeviceKey(auth.AgentCredential{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `custody "yubikey"`)
}

func TestEnrollDeviceKeyDiscardsTheKeyWhenNothingWasDelivered(t *testing.T) {
	isolateAgentConfig(t)
	pinEnrollEnv(t, map[string]string{}, "linux")
	keys := stubDeviceKey(t, nil)
	stubDeviceCeremony(t, nil, errors.New("the human closed the page"))
	_, err := runDeviceKeyEnroll(t, "--device-key", "tpm")
	require.Error(t, err)
	assert.Equal(t, 1, keys.discarded)
	assert.Nil(t, keys.activated)
}

func TestEnrollDeviceKeyRefusals(t *testing.T) {
	isolateAgentConfig(t)
	pinEnrollEnv(t, map[string]string{}, "linux")
	stubEnclaveReady(t, errors.New("no helper beside this cilock"))
	for name, args := range map[string][]string{
		"an enclave not ready":    {"--device-key", "secure_enclave"},
		"an unknown custody":      {"--device-key", "yubikey"},
		"the loopback":            {"--device-key", "tpm", "--device=false"},
		"past a year":             {"--device-key", "tpm", "--ttl", "8761h"},
		"past a week without key": {"--ttl", "720h"},
	} {
		t.Run(name, func(t *testing.T) {
			keys := stubDeviceKey(t, nil)
			params := stubDeviceCeremony(t, nil, errors.New("no ceremony may run"))
			stubEnrollCeremony(t, nil, errors.New("no ceremony may run"))
			pinEnrollEnv(t, map[string]string{}, "linux")
			_, err := runDeviceKeyEnroll(t, args...)
			require.Error(t, err)
			assert.Zero(t, keys.created, "no key is generated for a refused command")
			assert.Nil(t, params.DeviceKey)
		})
	}
}

// A build that cannot open a device key generates nothing and asks the
// platform for nothing: a principal it could not activate is never minted.
func TestEnrollDeviceKeyRefusesWithoutAKeyOpener(t *testing.T) {
	isolateAgentConfig(t)
	pinEnrollEnv(t, map[string]string{}, "linux")
	keys := stubDeviceKey(t, nil)
	auth.AgentDeviceKeyOpener = nil
	params := stubDeviceCeremony(t, nil, errors.New("no ceremony may run"))
	_, err := runDeviceKeyEnroll(t, "--device-key", "tpm")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nothing was created")
	assert.Zero(t, keys.created)
	assert.Nil(t, params.DeviceKey)
}

// On a real (software) TPM: the key is generated there, its blob refuses a
// second generation, and what it signs verifies against its public half.
// No CI runner has swtpm, so this skips there; run it locally.
func TestCreateTPMDeviceKeyOnSWTPM(t *testing.T) {
	bin, err := exec.LookPath("swtpm")
	if err != nil {
		if os.Getenv("NODETPM_REQUIRE_SWTPM") == "1" {
			t.Fatal("swtpm not on PATH and NODETPM_REQUIRE_SWTPM=1")
		}
		t.Skip("swtpm not on PATH")
	}
	cp, pp := freePort(t), freePort(t)
	sw := exec.Command(bin, "socket", "--tpm2", "--tpmstate", "dir="+t.TempDir(),
		"--server", "type=tcp,bindaddr=127.0.0.1,port="+cp, "--ctrl", "type=tcp,bindaddr=127.0.0.1,port="+pp,
		"--flags", "not-need-init,startup-clear")
	require.NoError(t, sw.Start())
	t.Cleanup(func() { _ = sw.Process.Kill(); _ = sw.Wait() })
	cfg := tcp.Config{CommandAddress: "127.0.0.1:" + cp, PlatformAddress: "127.0.0.1:" + pp}
	tpmConn, err := tcp.Open(cfg)
	for deadline := time.Now().Add(10 * time.Second); err != nil && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		tpmConn, err = tcp.Open(cfg)
	}
	require.NoError(t, err, "swtpm did not come up")
	t.Cleanup(func() { _ = tpmConn.Close() })

	dir := t.TempDir()
	h, err := createTPMDeviceKey(tpmConn, dir)
	require.NoError(t, err)
	defer h.close()
	digest := sha256.Sum256([]byte("nonce"))
	sig, err := h.signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(h.signer.Public().(*ecdsa.PublicKey), digest[:], sig))

	_, err = createTPMDeviceKey(tpmConn, dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already holds a device key")

	// What the exchange later loads is the key the ceremony registered.
	reopened, err := agentdevicekey.Open(tpmConn, dir)
	require.NoError(t, err)
	assert.True(t, reopened.Public().(*ecdsa.PublicKey).Equal(h.signer.Public()))
	reopened.Close()

	h.discard()
	_, err = os.Stat(filepath.Join(dir, agentdevicekey.FileName))
	assert.True(t, errors.Is(err, os.ErrNotExist))
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close() //nolint:errcheck // best effort
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}
