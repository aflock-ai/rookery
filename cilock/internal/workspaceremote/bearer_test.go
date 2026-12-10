// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package workspaceremote

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// An enrolled agent asks with a compute bearer it mints from its refresh
// credential (judge c6d.md C6D-D4 amended, C6D-D9), and every refusal ends
// the run with the platform's reason.

// agentRig is newRig asking as an enrolled agent.
func agentRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.cfg.Bearer = &ComputeBearer{PlatformURL: r.cfg.PlatformURL, TenantID: tenantID, AgentID: "agent-1", RefreshCredential: "agent-refresh"}
	return r
}

func TestAgentMintsABearerAsksForTheGrantAndRunsTheStep(t *testing.T) {
	r := agentRig(t)
	res, err := r.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if r.p.minted != 1 || res.GrantID == "" {
		t.Fatalf("minted %d bearers, grant %q", r.p.minted, res.GrantID)
	}
	// A second run in the bearer's life reuses it.
	if _, err := r.run(t); err != nil || r.p.minted != 1 {
		t.Fatalf("second run: minted %d, %v", r.p.minted, err)
	}
}

// A bearer near its expiry is replaced before it is sent, so it never lapses
// in the middle of a grant request's wait; one the carrier refuses with 401
// is replaced once.
func TestAgentBearerThatExpiresMidPollIsReplaced(t *testing.T) {
	r := agentRig(t)
	r.p.bearerTTL = 30 * time.Second // inside bearerMargin: every request mints
	r.p.notPolled = 2
	if _, err := r.run(t); err != nil {
		t.Fatal(err)
	}
	if r.p.minted != 3 {
		t.Fatalf("minted %d bearers over three requests, want 3", r.p.minted)
	}

	r = agentRig(t)
	r.p.lapsed = map[string]bool{"compute-1": true}
	if _, err := r.run(t); err != nil {
		t.Fatalf("a lapsed bearer was not replaced: %v", err)
	}
	if r.p.minted != 2 {
		t.Fatalf("minted %d, want 2", r.p.minted)
	}

	r = agentRig(t)
	r.p.lapsed = map[string]bool{"compute-1": true, "compute-2": true}
	if _, err := r.run(t); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("a second 401 must end the run, got %v", err)
	}
}

// Every refusal fails closed and names the platform's reason.
func TestAgentRunFailsClosedOnEveryRefusal(t *testing.T) {
	for name, c := range map[string]struct {
		setup func(*rig)
		want  string
	}{
		"credential refused": {func(r *rig) {
			r.cfg.Bearer.(*ComputeBearer).RefreshCredential = "stale"
		}, "refused the enrolled agent's credential (401): invalid_credential"},
		"no door": {func(r *rig) { r.p.mintStatus = http.StatusNotFound }, "no compute-token door"},
		"door unavailable": {func(r *rig) {
			r.p.mintStatus, r.p.mintBody = http.StatusServiceUnavailable, `{"error":"signer_unavailable"}`
		}, "answered 503: signer_unavailable"},
		"bearer already expired": {func(r *rig) { r.p.bearerTTL = -time.Minute }, "a bearer with expiry"},
		"not a person": {func(r *rig) {
			r.p.refuse = `403 {"error":"not_a_person","remediation":"Ask as a person"}`
		}, "(403): not_a_person: Ask as a person"},
		"not entitled": {func(r *rig) {
			r.p.refuse = `403 {"error":"not_entitled","remediation":"This organization cannot use Pushgate compute."}`
		}, "not_entitled"},
		"no workspace": {func(r *rig) {
			r.p.refuse = `404 {"error":"no_workspace","remediation":"No running workspace of yours"}`
		}, "(404): no_workspace"},
		"invalid request": {func(r *rig) {
			r.p.refuse = `400 {"error":"invalid_request","remediation":"agent endpoint: not public"}`
		}, "(400): invalid_request"},
		"unavailable": {func(r *rig) {
			r.p.refuse = `503 {"error":"unavailable","remediation":"try again"}`
		}, "(503): unavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			r := agentRig(t)
			c.setup(r)
			_, err := r.run(t)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error containing %q", err, c.want)
			}
			if strings.Contains(err.Error(), "agent-refresh") {
				t.Fatal("the refresh credential appears in an error")
			}
		})
	}
}

// A person's login the carrier refuses with 401 is not offered twice, and no
// source at all fails closed.
func TestLoginBearerAndNoBearerFailClosed(t *testing.T) {
	r := newRig(t)
	r.p.lapsed = map[string]bool{"person-token": true}
	if _, err := r.run(t); err == nil || !strings.Contains(err.Error(), "cilock login") {
		t.Fatalf("got %v", err)
	}
	r = newRig(t)
	r.cfg.Bearer = nil
	if _, err := r.run(t); err == nil || !strings.Contains(err.Error(), "no credential") {
		t.Fatalf("got %v", err)
	}
	if _, err := LoginBearer("x").Bearer(context.Background(), true); err == nil || errors.Is(err, ErrNotPolling) {
		t.Fatalf("a fresh login bearer must be refused, got %v", err)
	}
}
