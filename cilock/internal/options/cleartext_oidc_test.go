// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cleartexttest"
)

// TestGitHubOIDCFetchNeverSendsTheRunnerBearerInClear is the run-side entry of
// the #24994 universal (cli's TestNoBearerReachesCleartext covers the rest): the
// runner bearer never reaches http:// on a host that is not loopback, directly
// or by redirect, and a refusal is not retried.
func TestGitHubOIDCFetchNeverSendsTheRunnerBearerInClear(t *testing.T) {
	prevSleep := oidcSleep
	t.Cleanup(func() { oidcSleep = prevSleep })
	oidcSleep = func(time.Duration) { t.Error("a cleartext refusal was retried") }

	for _, mode := range cleartexttest.Modes {
		t.Run(mode.String(), func(t *testing.T) {
			rig := cleartexttest.New(t)
			t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", rig.Base(mode)+"/token")
			t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", cleartexttest.Bearer)
			if _, err := fetchGitHubOIDCToken("aud"); err == nil {
				t.Fatal("fetched a token from a cleartext endpoint")
			}
			if leaked := rig.Leaked(); len(leaked) > 0 {
				t.Fatalf("the cleartext listener received a credential: %q", leaked)
			}
			if mode == cleartexttest.Redirect && rig.Redirected() == 0 {
				t.Fatal("the https redirector was never reached, so the redirect hop went untested")
			}
		})
	}
}
