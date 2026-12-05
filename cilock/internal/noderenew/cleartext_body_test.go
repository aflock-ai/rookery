// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package noderenew

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cleartexttest"
)

// TestNoRenewalProofReachesCleartext is #25031 for the renewal door: the
// signed proof is refused by the transport, under Renew's own
// RequireSecurePlatformURL check.
func TestNoRenewalProofReachesCleartext(t *testing.T) {
	body, err := json.Marshal(Request{TenantID: "t", RegistrationID: "r", AgentID: "a", Nonce: "n", Proof: cleartexttest.Bearer, SealPub: "p", State: "s"})
	if err != nil {
		t.Fatal(err)
	}
	cleartexttest.RunBodySecrets(t, map[string]func(context.Context, string){
		"renewal request (Renewer.post)": func(ctx context.Context, base string) {
			_, _, _ = (&Renewer{BaseURL: base}).post(ctx, strings.TrimRight(base, "/")+Path, body)
		},
	})
}
