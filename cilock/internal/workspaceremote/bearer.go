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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Bearer is the credential a grant request carries. fresh is true after the
// carrier answered 401, so the source must not offer the same bearer again.
type Bearer interface {
	Bearer(ctx context.Context, fresh bool) (string, error)
}

// LoginBearer is a person's own cilock login holding compute:workspace
// (c6d.md C6D-D4 amended). It cannot be renewed here.
type LoginBearer string

func (l LoginBearer) Bearer(_ context.Context, fresh bool) (string, error) {
	if fresh {
		return "", errors.New("workspaceremote: the platform no longer accepts this cilock login for a grant: run `cilock login` again")
	}
	return string(l), nil
}

const (
	computeTokenPath = "/api/agent/compute-token" //nolint:gosec // G101 false positive: a route path, not a credential
	// bearerMargin is how long before its expiry a compute bearer is replaced,
	// so a bearer never lapses during a grant request's 25 s wait.
	bearerMargin = time.Minute
)

// ComputeBearer is an enrolled agent's compute bearer (c6d.md C6D-D9): its
// refresh credential exchanged at the platform's compute-token door for a
// short-lived bearer confined to asking for a grant, minted when first needed
// and again when it nears expiry or the carrier refuses it.
type ComputeBearer struct {
	PlatformURL       string // origin
	TenantID, AgentID string
	RefreshCredential string // SECRET: sent to the compute-token door and nowhere else
	HTTP              *http.Client
	Now               func() time.Time

	mu    sync.Mutex
	token string
	exp   time.Time
}

func (b *ComputeBearer) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

func (b *ComputeBearer) Bearer(ctx context.Context, fresh bool) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !fresh && b.token != "" && b.now().Add(bearerMargin).Before(b.exp) {
		return b.token, nil
	}
	b.token = ""
	in, err := json.Marshal(map[string]string{"tenant_id": b.TenantID, "agent_id": b.AgentID, "refresh_credential": b.RefreshCredential})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.PlatformURL+computeTokenPath, bytes.NewReader(in))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	body, status, err := readAnswer(b.HTTP, req)
	if err != nil {
		return "", err
	}
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "", fmt.Errorf("workspaceremote: the platform refused the enrolled agent's credential (%d): %s; re-enroll the agent with `cilock enroll agent --tenant %s`", status, platformError(body), b.TenantID)
	case status == http.StatusNotFound:
		return "", errors.New("workspaceremote: the platform has no compute-token door; it predates agent compute grants")
	case status != http.StatusOK:
		return "", fmt.Errorf("workspaceremote: the compute-token door answered %d: %s", status, platformError(body))
	}
	var out struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Token == "" {
		return "", errors.New("workspaceremote: the compute-token door returned no bearer")
	}
	exp, err := time.Parse(time.RFC3339, out.ExpiresAt)
	if err != nil || !exp.After(b.now()) {
		return "", fmt.Errorf("workspaceremote: the compute-token door returned a bearer with expiry %q", out.ExpiresAt)
	}
	b.token, b.exp = out.Token, exp
	return b.token, nil
}
