// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// TestSignResolvePlatformDefaults_AgentEnrolledNeverExchangesHumanSession: the
// keyless sign path itself, not only cli/sign.go's refusal in front of it,
// never exchanges the human stores at /oauth/sign-token while an agent is
// enrolled for the platform (#12941). Same state as the binding-gate tests:
// enrolled agent, expired cilock session, jctl token.
func TestSignResolvePlatformDefaults_AgentEnrolledNeverExchangesHumanSession(t *testing.T) {
	agent := func(u string) auth.AgentCredential {
		return auth.AgentCredential{PlatformURL: u, TenantID: "t-1", AgentID: "a-1",
			RefreshCredential: "agent-refresh-secret", ExpiresAt: time.Now().Add(time.Hour)}
	}
	for name, seed := range map[string]func(t *testing.T, u string){
		"active":  func(t *testing.T, u string) { mustNoErr(t, auth.SaveAgent(agent(u))) },
		"pending": func(t *testing.T, u string) { mustNoErr(t, auth.SavePendingAgent(agent(u))) },
		"expired": func(t *testing.T, u string) {
			a := agent(u)
			a.ExpiresAt = time.Now().Add(-time.Hour)
			mustNoErr(t, auth.SaveAgent(a))
		},
		"unreadable store": func(t *testing.T, _ string) {
			path, err := auth.AgentStorePath()
			mustNoErr(t, err)
			mustNoErr(t, os.MkdirAll(filepath.Dir(path), 0o700))
			mustNoErr(t, os.WriteFile(path, []byte("{not json"), 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			isolateForGate(t)
			noAmbientIdentity(t)
			var exchanged atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/oauth/sign-token" {
					exchanged.Add(1)
				}
				http.NotFound(w, r)
			}))
			t.Cleanup(srv.Close)
			seedExpiredSessionAndJctlToken(t, srv.URL)
			seed(t, srv.URL)

			cmd, so := newSignCmd(t)
			mustNoErr(t, cmd.ParseFlags([]string{"--platform-url", srv.URL}))
			so.ResolvePlatformDefaults(cmd)

			if n := exchanged.Load(); n != 0 {
				t.Fatalf("/oauth/sign-token hit %d times; the human stores must not be exchanged while an agent is enrolled", n)
			}
			if got := cmd.Flags().Lookup("signer-fulcio-token").Value.String(); got != "" {
				t.Fatalf("signer-fulcio-token = %q, want empty", got)
			}
		})
	}
}

func mustNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
