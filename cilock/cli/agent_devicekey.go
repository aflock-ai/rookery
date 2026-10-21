// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"crypto"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/spf13/cobra"
)

// `cilock enroll agent --device --device-key tpm`: a device-bound (tier B)
// principal, docs/design/planned/device-key-enrollment-ceremony.md in the
// judge repository. The key is generated inside this machine's TPM, its public
// half and a proof of possession travel on this command's own device-flow
// request, and the principal is activated by signing its first exchange nonce
// with that key. There is no refresh credential at any point.
const (
	// agentTTLMaxDeviceKey is the platform's ceiling for a device-bound
	// principal (judge-api agentPrincipalLifetime).
	agentTTLMaxDeviceKey = 365 * 24 * time.Hour
	// deviceKeyActivationWindow is how long the platform keeps a delivered
	// principal activatable. Activation is attempted at once and bounded by it.
	deviceKeyActivationWindow = 10 * time.Minute
	// deviceKeyTPMPath is nodetpm.DefaultDevice, which exists on Linux only;
	// elsewhere nodetpm.OpenDevice refuses.
	deviceKeyTPMPath = "/dev/tpmrm0"
)

// The device-bound exchange (auth.ExchangeAgentCredential, #14669) signs its
// nonce with whatever auth.AgentDeviceKeyOpener returns. This build answers
// with the TPM key the enrollment generated beside the agent store, so every
// exchange of a device-bound principal, its activation included, is a proof
// made inside this machine's TPM.
func init() { auth.AgentDeviceKeyOpener = openAgentDeviceKey }

// openAgentDeviceKey opens this machine's TPM and loads the agent store's
// device key. The exchange checks the key's thumbprint against the stored
// principal before it sends anything.
var openAgentDeviceKey = func(auth.AgentCredential) (crypto.Signer, func(), error) {
	storePath, err := auth.AgentStorePath()
	if err != nil {
		return nil, nil, err
	}
	tpm, err := nodetpm.OpenDevice(deviceKeyTPMPath)
	if err != nil {
		return nil, nil, fmt.Errorf("open the TPM: %w", err)
	}
	key, err := agentdevicekey.Open(tpm, filepath.Dir(storePath))
	if err != nil {
		_ = tpm.Close()
		return nil, nil, err
	}
	return key, func() { key.Close(); _ = tpm.Close() }, nil
}

// deviceKeyHandle is a ceremony's key: its signer, close to release it, and
// discard to delete its blob when no principal was delivered for it.
type deviceKeyHandle struct {
	signer  crypto.Signer
	close   func()
	discard func()
}

// createDeviceKey makes the ceremony's key. A package variable so the
// command's own decisions are tested without a TPM; createTPMDeviceKey is
// tested against swtpm.
var createDeviceKey = func(dir string) (*deviceKeyHandle, error) {
	tpm, err := nodetpm.OpenDevice(deviceKeyTPMPath)
	if err != nil {
		return nil, fmt.Errorf("--device-key tpm: open the TPM: %w", err)
	}
	h, err := createTPMDeviceKey(tpm, dir)
	if err != nil {
		_ = tpm.Close()
		return nil, err
	}
	release := h.close
	h.close = func() { release(); _ = tpm.Close() }
	return h, nil
}

// createTPMDeviceKey generates a key in tpm, writes its wrapped blob to dir,
// and loads it. A store that already holds a key is refused: a new key is a
// new principal, never a silent replacement.
func createTPMDeviceKey(tpm transport.TPM, dir string) (*deviceKeyHandle, error) {
	blob := filepath.Join(dir, agentdevicekey.FileName)
	if _, err := agentdevicekey.Generate(tpm, dir); err != nil {
		if errors.Is(err, agentdevicekey.ErrExists) {
			return nil, fmt.Errorf("--device-key tpm: %s already holds a device key, and a new device-bound principal needs a new key; nothing was created", blob)
		}
		return nil, err
	}
	discard := func() { _ = os.Remove(blob) }
	key, err := agentdevicekey.Open(tpm, dir)
	if err != nil {
		discard()
		return nil, err
	}
	return &deviceKeyHandle{signer: key, close: key.Close, discard: discard}, nil
}

// checkDeviceKeyFlags admits --device-key: tpm only (Secure Enclave is #12013),
// the device flow only, and only when this binary can activate the result.
func checkDeviceKeyFlags(deviceKey string, deviceChanged, deviceFlag bool) error {
	if deviceKey != agentdevicekey.Custody {
		return fmt.Errorf("--device-key %q is not supported; the only custody this cilock offers is %q", deviceKey, agentdevicekey.Custody)
	}
	if deviceChanged && !deviceFlag {
		return errors.New("--device-key enrolls over the device flow only: the key must reach the platform on cilock's own request, never through a browser")
	}
	if auth.AgentDeviceKeyOpener == nil {
		return errors.New("--device-key: this cilock cannot open a device key to activate the principal with; nothing was created")
	}
	return nil
}

// enrollDeviceBound runs the device ceremony with a fresh TPM key and
// activates what it delivers within the platform's window.
func enrollDeviceBound(cmd *cobra.Command, url string, params auth.EnrollParams) (*auth.DeviceEnrollResult, auth.AgentSigningIdentity, error) {
	var none auth.AgentSigningIdentity
	storePath, err := auth.AgentStorePath()
	if err != nil {
		return nil, none, err
	}
	dir := filepath.Dir(storePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, none, fmt.Errorf("create the agent store directory: %w", err)
	}
	key, err := createDeviceKey(dir)
	if err != nil {
		return nil, none, err
	}
	params.DeviceKey = &auth.DeviceKey{Signer: key.signer, Custody: agentdevicekey.Custody}
	res, err := runEnrollCeremony(cmd, url, params, true)
	// The ceremony's handle is released before activation, which loads the
	// key again through auth.AgentDeviceKeyOpener like every later exchange.
	key.close()
	if err != nil {
		// Nothing was delivered for this key, so nothing will ever use it.
		key.discard()
		return nil, none, err
	}
	// Activation is the first device-bound exchange, made at once: the
	// platform refuses it once the principal is deviceKeyActivationWindow old.
	activated, err := activateEnrolledAgent(url, *res.Cred)
	if err != nil {
		return nil, none, fmt.Errorf("the device-bound agent principal was delivered but not activated, and the platform refuses activation %s after enrollment; "+
			"if this does not clear, remove it and enroll again: %w", deviceKeyActivationWindow, err)
	}
	return res, activated, nil
}
