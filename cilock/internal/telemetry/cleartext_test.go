// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package telemetry

import (
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cleartexttest"
)

// TestTelemetryNeverSendsTheBearerInClear is telemetry's entry of the #24994
// universal (cli's TestNoBearerReachesCleartext covers the rest).
func TestTelemetryNeverSendsTheBearerInClear(t *testing.T) {
	prev := endpoint
	t.Cleanup(func() { endpoint = prev })
	for _, mode := range cleartexttest.Modes {
		t.Run(mode.String(), func(t *testing.T) {
			rig := cleartexttest.New(t)
			endpoint = rig.Base(mode) + "/cli/t"
			postEvent(cleartexttest.Bearer, "acct", "user", "run", "v0", "ok")
			if leaked := rig.Leaked(); len(leaked) > 0 {
				t.Fatalf("the cleartext listener received a credential: %q", leaked)
			}
			if mode == cleartexttest.Redirect && rig.Redirected() == 0 {
				t.Fatal("the https redirector was never reached, so the redirect hop went untested")
			}
		})
	}
}
