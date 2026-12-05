// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cleartexttest"
)

// TestNoBodySecretReachesCleartext is #25031 for this package: each request
// whose body carries a secret (or whose answer is one) is refused by the
// transport, not only by the RequireSecurePlatformURL check above it. Each
// entry is the function under that check, handed a cleartext base.
func TestNoBodySecretReachesCleartext(t *testing.T) {
	isolateConfig(t)
	prevUnit := deviceIntervalUnit
	deviceIntervalUnit = time.Millisecond
	t.Cleanup(func() { deviceIntervalUnit = prevUnit })
	workloadFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(workloadFile, []byte(cleartexttest.Bearer), 0o600); err != nil {
		t.Fatal(err)
	}
	approval, _ := json.Marshal(map[string]any{"workload": map[string]string{"token": cleartexttest.Bearer}})

	cleartexttest.RunBodySecrets(t, map[string]func(context.Context, string){
		"agent exchange, refresh credential (postAgentExchange)": func(_ context.Context, base string) {
			_, _ = postAgentExchange(base, AgentCredential{TenantID: "t", AgentID: "a", RefreshCredential: cleartexttest.Bearer})
		},
		"agent exchange, workload token (postAgentExchange)": func(_ context.Context, base string) {
			_, _ = postAgentExchange(base, AgentCredential{TenantID: "t", AgentID: "a", CredentialKind: CredentialKindWorkload, WorkloadTokenFile: workloadFile})
		},
		"device code poll (pollDevice: DeviceApproval, DeviceEnroll)": func(ctx context.Context, base string) {
			dc := &deviceCodeResponse{DeviceCode: cleartexttest.Bearer, Interval: 1}
			_ = pollDevice(ctx, base, "cilock", dc, 200*time.Millisecond, func([]byte) error { return nil })
		},
		"device authorization, its answer is the device code (requestDeviceApproval)": func(ctx context.Context, base string) {
			_, _ = requestDeviceApproval(ctx, base, ApprovalRequest{ClientID: "cilock", Scopes: []string{"s"}, Approval: json.RawMessage(`{"kind":"k"}`)})
		},
		"agent enroll approval carrying a workload token (DeviceEnroll)": func(ctx context.Context, base string) {
			_, _ = requestDeviceApproval(ctx, base, ApprovalRequest{ClientID: agentEnrollClientID, Scopes: []string{agentEnrollScope}, Approval: approval})
		},
	})
}
