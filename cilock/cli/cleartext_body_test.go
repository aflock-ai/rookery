// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cleartexttest"
)

// TestNoBodySecretReachesCleartext is #25031 for this package: the refresh
// credential the ceremony-token door takes and the Pushgate setup secret are
// refused by the transport, under their call sites' own
// RequireSecurePlatformURL checks.
func TestNoBodySecretReachesCleartext(t *testing.T) {
	ceremony, _ := json.Marshal(map[string]string{"tenant_id": "t", "agent_id": "a", "refresh_credential": cleartexttest.Bearer})
	cleartexttest.RunBodySecrets(t, map[string]func(context.Context, string){
		"ceremony token, refresh credential (mintCeremonyBearer)": func(ctx context.Context, base string) {
			_, _, _ = ceremonyCall(ctx, http.MethodPost, base, agentCeremonyTokenPath, "", ceremony)
		},
		"pushgate setup link redemption (redeemPushgateSetupLink)": func(ctx context.Context, base string) {
			_, _ = redeemPushgateSetupLink(ctx, pushgateSetupLink{agent: "a", setup: cleartexttest.Bearer, redeemURL: base + "/gh/o/r/agent-setup/redeem"})
		},
	})
}
