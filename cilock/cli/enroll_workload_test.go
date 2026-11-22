// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// `cilock enroll agent --workload-token-file F --tenant T` (judge
// docs/design/planned/agent-workload-identity.md §2.4): a pod enrolls over the
// device flow, desktop or not, and the token file reaches the ceremony.

const workloadTestTenant = "bb84a7e4-9ce3-434b-a0c6-d9e6e247ec16"

func TestEnrollWorkloadTakesTheDeviceFlowWithTheTokenFile(t *testing.T) {
	isolateAgentConfig(t)
	params := stubDeviceCeremony(t, &auth.DeviceEnrollResult{Cred: &auth.AgentCredential{
		PlatformURL: "https://platform.example.com", TenantID: workloadTestTenant, AgentID: "a-1",
		CredentialKind: auth.CredentialKindWorkload, WorkloadTokenFile: "/var/run/secrets/platform/token",
	}}, nil)
	stubEnrollCeremony(t, nil, errors.New("the browser flow must not run"))
	pinEnrollEnv(t, map[string]string{}, "darwin") // a desktop still takes the device flow
	calls := stubActivation(t, nil)
	out, err := runDeviceKeyEnroll(t, "--workload-token-file", "/var/run/secrets/platform/token", "--tenant", workloadTestTenant, "--ttl", "2160h")
	require.NoError(t, err, out)
	assert.Equal(t, "/var/run/secrets/platform/token", params.WorkloadTokenFile)
	assert.Equal(t, workloadTestTenant, params.Tenant)
	assert.Nil(t, params.DeviceKey)
	assert.Equal(t, 1, *calls, "activated by the first exchange")
	assert.Contains(t, out, "WXYZ-2345", "the human is told where to approve")
}

func TestEnrollWorkloadRefusals(t *testing.T) {
	for name, args := range map[string][]string{
		"no tenant":       {"--workload-token-file", "/t"},
		"an empty path":   {"--workload-token-file=", "--tenant", workloadTestTenant},
		"a blank path":    {"--workload-token-file", " ", "--tenant", workloadTestTenant},
		"with a key":      {"--workload-token-file", "/t", "--tenant", workloadTestTenant, "--device-key", "tpm"},
		"the loopback":    {"--workload-token-file", "/t", "--tenant", workloadTestTenant, "--device=false"},
		"past a year":     {"--workload-token-file", "/t", "--tenant", workloadTestTenant, "--ttl", "8761h"},
		"an empty tenant": {"--workload-token-file", "/t", "--tenant", " "},
	} {
		t.Run(name, func(t *testing.T) {
			isolateAgentConfig(t)
			params := stubDeviceCeremony(t, nil, errors.New("no ceremony may run"))
			stubEnrollCeremony(t, nil, errors.New("no ceremony may run"))
			pinEnrollEnv(t, map[string]string{}, "linux")
			_, err := runDeviceKeyEnroll(t, args...)
			require.Error(t, err)
			assert.Empty(t, params.WorkloadTokenFile, "refused before any ceremony")
			assert.Empty(t, params.Tenant, "no ceremony ran, workload or bearer")
		})
	}
}
