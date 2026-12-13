// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build agentdoor_softkey

package cli

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// A cilock built with -tags agentdoor_softkey opens a device-bound agent's
// key from a PEM file beside the agent store instead of a TPM or a Secure
// Enclave. Its one user is judge's agent-door contract test for
// GET /api/agent/exchange-nonce (judge-api agent_door_exchange_nonce_contract_test.go,
// docs/design/planned/agent-path-guards.md door 2): the door is a server
// contract, the CI runner has no TPM device, and the key's custody is not
// what the door decides. Everything after the opener (the thumbprint check,
// the nonce GET, the proof, the exchange) is the code every cilock runs. No
// release build passes this tag, and without it this file is not compiled.

// agentDoorSoftKeyFile is the PEM (SEC 1 "EC PRIVATE KEY") the test writes
// beside agent-credentials.json.
const agentDoorSoftKeyFile = "agent-door-softkey.pem"

// init runs after agent_devicekey.go's (files initialise in name order), so
// this opener replaces the hardware one.
func init() {
	auth.AgentDeviceKeyOpener = func(auth.AgentCredential) (crypto.Signer, func(), error) {
		storePath, err := auth.AgentStorePath()
		if err != nil {
			return nil, nil, err
		}
		raw, err := os.ReadFile(filepath.Join(filepath.Dir(storePath), agentDoorSoftKeyFile)) //nolint:gosec // the test's own store directory
		if err != nil {
			return nil, nil, fmt.Errorf("agentdoor_softkey: %w", err)
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			return nil, nil, errors.New("agentdoor_softkey: no PEM block")
		}
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("agentdoor_softkey: %w", err)
		}
		return key, nil, nil
	}
}
