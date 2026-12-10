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

package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/config"
)

// The first-run ceremony (docs/design/planned/pushgate-first-run.md): one
// device-code request carries the whole setup the person approves with one
// passkey, and the agent's own credential comes back sealed to the key the
// request names. It is the node approval's shape (the request opens a
// ceremony at the approver's session; the credential is sealed at commit) with
// the enrollment's delivery, so the delivery is opened by openDeviceDelivery
// unchanged.
const (
	pushgateInitClientID = "cilock-pushgate-init"
	pushgateInitScope    = "pushgate:init"
	pushgateInitKind     = "cilock.pushgate-init.v1"
)

// PushgateInitParams is what a first run asks for.
type PushgateInitParams struct {
	// DisplayName labels the agent on the approval page; empty means a label
	// naming this host.
	DisplayName string
	// Repo is the repository (owner/name) the agent is scoped to.
	Repo string
	TTL  time.Duration
	// Tenant and Approver bind the delivery as enrollment's flags do: a
	// delivery for another tenant, or approved by another person, is refused
	// and nothing is stored. Empty means unbound.
	Tenant, Approver string
	// SetupRequest builds the `pushgate-setup` open body the person approves,
	// given the SHA-256 (hex) of the seal key the agent will be enrolled with.
	// The key is generated here so the grant can name it before anything is
	// sent: an approval for key A is never claimed by an enrollment of key B.
	SetupRequest func(agentKeySHA256 string) (json.RawMessage, error)
}

// pushgateInitApproval is what the person is shown and the platform digests.
type pushgateInitApproval struct {
	Kind          string          `json:"kind"`
	SealPub       string          `json:"seal_pub"`
	State         string          `json:"state"`
	Name          string          `json:"name"`
	Repo          string          `json:"repo"`
	TTLSeconds    int64           `json:"ttl_seconds"`
	Host          string          `json:"host"`
	TenantID      string          `json:"tenant_id,omitempty"`
	ApproverEmail string          `json:"approver_email,omitempty"`
	SetupRequest  json.RawMessage `json:"setup_request"`
}

// SealKeySHA256 is the digest a grant names an agent key by: SHA-256 of the
// 65-byte uncompressed P-256 point the seal public key is, as lowercase hex.
func sealKeySHA256(sealPubB64 string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(sealPubB64)
	if err != nil || len(raw) != 65 {
		return "", errors.New("the seal key is not an uncompressed P-256 point")
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// DevicePushgateInit runs the first-run ceremony: it asks the platform for a
// code carrying the setup request, tells the person where to approve it, and
// polls until the approval delivers the agent's credential, which it stores
// PENDING exactly as DeviceEnroll does; the caller activates it.
func DevicePushgateInit(ctx context.Context, judgeURL string, params PushgateInitParams, prompt DevicePrompt) (*DeviceEnrollResult, error) {
	if prompt == nil {
		return nil, errors.New("a first run needs a prompt: an approval nobody is told about is a hang")
	}
	if params.SetupRequest == nil {
		return nil, errors.New("a first run needs a setup request")
	}
	judgeURL = NormalizeURL(judgeURL)
	if err := config.RequireSecurePlatformURL(judgeURL); err != nil {
		return nil, err
	}
	if err := AgentStoreAdmitsNewAgent(judgeURL); err != nil {
		return nil, err
	}
	state, err := newState()
	if err != nil {
		return nil, err
	}
	seal, err := newEnrollSealKey()
	if err != nil {
		return nil, err
	}
	digest, err := sealKeySHA256(seal.PublicKeyB64())
	if err != nil {
		return nil, err
	}
	setup, err := params.SetupRequest(digest)
	if err != nil {
		return nil, err
	}
	approval, err := json.Marshal(pushgateInitApprovalFor(seal.PublicKeyB64(), state, params, setup))
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(judgeURL, "/")
	dc, err := requestDeviceApproval(ctx, base, ApprovalRequest{
		ClientID: pushgateInitClientID, Scopes: []string{pushgateInitScope}, Approval: approval,
	})
	if err != nil {
		return nil, err
	}
	prompt(dc.UserCode, dc.VerificationURI, dc.VerificationURIComplete)

	timeout := agentEnrollDeviceTimeout
	if dc.ExpiresIn > 0 && time.Duration(dc.ExpiresIn)*time.Second < timeout {
		timeout = time.Duration(dc.ExpiresIn) * time.Second
	}
	var result *DeviceEnrollResult
	err = pollDevice(ctx, base, pushgateInitClientID, dc, timeout, func(raw []byte) error {
		r, openErr := openDeviceDelivery(judgeURL, raw, state, seal, deliveryBinding{Tenant: params.Tenant, Approver: params.Approver}, "", "")
		result = r
		return openErr
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func pushgateInitApprovalFor(sealPub, state string, p PushgateInitParams, setup json.RawMessage) pushgateInitApproval {
	host, _ := os.Hostname()
	host = strings.TrimSpace(host)
	if host == "" {
		host = "unknown host"
	}
	name := strings.TrimSpace(p.DisplayName)
	if name == "" {
		name = "cilock agent on " + host
	}
	ttl := p.TTL
	if ttl <= 0 {
		ttl = agentEnrollDefaultTTL
	}
	return pushgateInitApproval{
		Kind: pushgateInitKind, SealPub: sealPub, State: state, Name: name, Repo: p.Repo,
		TTLSeconds: int64(ttl / time.Second), Host: host, TenantID: p.Tenant, ApproverEmail: p.Approver,
		SetupRequest: setup,
	}
}
