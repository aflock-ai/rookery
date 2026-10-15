// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/config"
)

// The device-flow variant of the agent-enrollment ceremony
// (docs/design/agent-enroll-device-flow.md in the judge repository). Same
// human half, same seal; the only change is the last hop. Instead of the
// browser POSTing the sealed credential to a loopback port on THIS machine,
// the browser hands the ciphertext to the platform and this command POLLS for
// it with a device code that never leaves the process. That is what lets a
// mint worker reached over SSH enroll while its human approves on a laptop.
const (
	agentEnrollClientID  = "cilock-agent-enroll"
	agentEnrollScope     = "agent:enroll"
	agentEnrollKind      = "cilock.agent-enroll.v1"
	agentEnrollTokenType = "agent-enrollment"
	// agentEnrollDefaultTTL is sent when --ttl is not given: the platform
	// requires an explicit lifetime on a device request so it never resolves
	// a default of its own. Eight hours is the platform's own default.
	agentEnrollDefaultTTL = 8 * time.Hour
	// agentEnrollDeviceTimeout is this client's patience. The platform's
	// expires_in wins when shorter.
	agentEnrollDeviceTimeout = 15 * time.Minute
)

// DeviceEnrollResult is what a device ceremony delivered: the stored
// credential's IDENTIFIERS (its secret is blanked) plus who approved it and
// where, which the command prints so a human can spot an enrollment into an
// organization they did not choose.
type DeviceEnrollResult struct {
	Cred          *AgentCredential
	TenantName    string
	ApproverEmail string
}

// DevicePrompt tells the human where to go. It receives the user code and the
// verification URIs, and nothing else: the device code, the seal state and the
// private key are never handed to anything that prints.
type DevicePrompt func(userCode, verificationURI, verificationURIComplete string)

type agentEnrollApproval struct {
	Kind       string `json:"kind"`
	SealPub    string `json:"seal_pub"`
	State      string `json:"state"`
	Name       string `json:"name"`
	Repo       string `json:"repo,omitempty"`
	TTLSeconds int64  `json:"ttl_seconds"`
	Host       string `json:"host"`
	TenantID   string `json:"tenant_id,omitempty"`
}

type agentEnrollDelivery struct {
	TokenType        string `json:"token_type"`
	TenantID         string `json:"tenant_id"`
	TenantName       string `json:"tenant_name"`
	AgentID          string `json:"agent_id"`
	DisplayName      string `json:"display_name"`
	ExpiresAt        string `json:"expires_at"`
	EphemeralPub     string `json:"ephemeral_pub"`
	SealedCredential string `json:"sealed_credential"`
	UserID           string `json:"user_id"`
	Email            string `json:"email"`
}

// DeviceEnroll runs the device-flow enrollment. It stores the delivered
// credential PENDING (exactly as the loopback callback does) and returns its
// identifiers; the caller then activates it with ActivateEnrolledAgent.
func DeviceEnroll(ctx context.Context, judgeURL string, params EnrollParams, prompt DevicePrompt) (*DeviceEnrollResult, error) {
	if prompt == nil {
		return nil, errors.New("device enrollment needs a prompt: a ceremony nobody is told about is a hang")
	}
	judgeURL = NormalizeURL(judgeURL)
	// The device code and the ciphertext travel here; a cleartext platform
	// URL would put both on the wire.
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
	approval, err := json.Marshal(deviceEnrollApproval(seal.PublicKeyB64(), state, params))
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(judgeURL, "/")
	dc, err := requestDeviceApproval(ctx, base, ApprovalRequest{
		ClientID: agentEnrollClientID, Scopes: []string{agentEnrollScope}, Approval: approval,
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
	err = pollDevice(ctx, base, agentEnrollClientID, dc, timeout, func(raw []byte) error {
		r, openErr := openDeviceDelivery(judgeURL, raw, state, seal, params.Tenant)
		result = r
		return openErr
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// deviceEnrollApproval builds what the human is shown. The name defaults to a
// label naming this host, and the lifetime is always explicit.
func deviceEnrollApproval(sealPub, state string, params EnrollParams) agentEnrollApproval {
	host, _ := os.Hostname()
	host = strings.TrimSpace(host)
	if host == "" {
		host = "unknown host"
	}
	name := strings.TrimSpace(params.DisplayName)
	if name == "" {
		name = "cilock agent on " + host
	}
	ttl := params.TTL
	if ttl <= 0 {
		ttl = agentEnrollDefaultTTL
	}
	return agentEnrollApproval{
		Kind: agentEnrollKind, SealPub: sealPub, State: state, Name: name,
		Repo: params.Repo, TTLSeconds: int64(ttl / time.Second), Host: host, TenantID: params.Tenant,
	}
}

// openDeviceDelivery checks and opens a successful poll's body, then stores
// the credential pending. Refusal-first: nothing is stored unless the body is
// an enrollment delivery naming an identity, in the bound tenant, that opens
// under this ceremony's key and state.
func openDeviceDelivery(judgeURL string, raw []byte, state string, seal *enrollSealKey, boundTenant string) (*DeviceEnrollResult, error) {
	var d agentEnrollDelivery
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("decode the enrollment delivery: %w", err)
	}
	if d.TokenType != agentEnrollTokenType {
		return nil, fmt.Errorf("the platform answered with a %q token, not an agent enrollment; nothing was stored", d.TokenType)
	}
	if d.TenantID == "" || d.AgentID == "" {
		return nil, errors.New("the enrollment delivery names no tenant or agent; nothing was stored")
	}
	if boundTenant != "" && !strings.EqualFold(d.TenantID, boundTenant) {
		return nil, fmt.Errorf("the enrollment was approved into tenant %s (%s), not the --tenant %s this command bound; nothing was stored",
			d.TenantID, d.TenantName, boundTenant)
	}
	credential, err := seal.openSealedCredential(d.EphemeralPub, d.SealedCredential, state)
	if err != nil {
		return nil, errors.New("the sealed credential could not be opened; nothing was stored")
	}
	expiresAt, err := parseCallbackExpiry(d.ExpiresAt)
	if err != nil {
		return nil, errors.New("the enrollment delivery carries an unreadable expires_at; nothing was stored")
	}
	cred := AgentCredential{
		PlatformURL: judgeURL, TenantID: d.TenantID, AgentID: d.AgentID,
		RefreshCredential: credential, ExpiresAt: expiresAt,
	}
	// PENDING, beside whatever is active; ActivateEnrolledAgent promotes it
	// only once the platform has redeemed it.
	if err := SavePendingAgent(cred); err != nil {
		return nil, fmt.Errorf("store the enrolled agent credential: %w", err)
	}
	cred.RefreshCredential = ""
	return &DeviceEnrollResult{Cred: &cred, TenantName: d.TenantName, ApproverEmail: d.Email}, nil
}
