// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package nodeapprove

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cleartexttest"
)

// TestNoDeviceCodeReachesCleartext is #25031 for node approval: the device
// code, and the request whose answer is the device code, are refused by the
// transport, under Wait's own RequireSecurePlatformURL check. The bodies are
// spelled as request and poll build them.
func TestNoDeviceCodeReachesCleartext(t *testing.T) {
	code, _ := json.Marshal(map[string]any{"client_id": ClientID, "scope": Scope, "approval": map[string]any{"kind": Kind}})
	poll, _ := json.Marshal(map[string]string{"grant_type": grantType, "device_code": cleartexttest.Bearer, "client_id": ClientID})
	cleartexttest.RunBodySecrets(t, map[string]func(context.Context, string){
		"approval code request, its answer is the device code (Client.request)": func(ctx context.Context, base string) {
			_, _, _ = (&Client{BaseURL: base}).post(ctx, codePath, code)
		},
		"device code poll (Client.poll)": func(ctx context.Context, base string) {
			_, _, _ = (&Client{BaseURL: base}).post(ctx, tokenPath, poll)
		},
	})
}
