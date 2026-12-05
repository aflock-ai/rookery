// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package nodeleaf

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cleartexttest"
)

// TestNoExchangeProofReachesCleartext is #25031 for the node exchange: the
// signed proof is refused by the transport, under Leaf's own
// RequireSecurePlatformURL check.
func TestNoExchangeProofReachesCleartext(t *testing.T) {
	body, err := json.Marshal(map[string]string{"tenant_id": "t", jsonRegistrationID: "r", "nonce": "n", "proof": cleartexttest.Bearer})
	if err != nil {
		t.Fatal(err)
	}
	cleartexttest.RunBodySecrets(t, map[string]func(context.Context, string){
		"node credential exchange (Source.do)": func(ctx context.Context, base string) {
			_, _, _ = (&Source{BaseURL: base}).do(ctx, http.MethodPost, base+Path, body)
		},
	})
}
