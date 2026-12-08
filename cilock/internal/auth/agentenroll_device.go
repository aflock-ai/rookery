// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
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
	// agentEnrollDefaultDeviceKeyTTL is the platform's default for a
	// device-bound principal (device-key-enrollment-ceremony.md §4.3).
	agentEnrollDefaultDeviceKeyTTL = 90 * 24 * time.Hour
	// agentEnrollProofTyp is the JWS typ the platform requires on the device
	// key's proof of possession over the request (§4.1).
	agentEnrollProofTyp = "cilock-agent-enroll+jws"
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

// DeviceKey asks the ceremony for a device-bound principal (tier B). The
// signer's public key is registered on THIS command's own TLS request to the
// platform, never through a browser, and the signer proves it holds the key
// by signing that request. Custody is a claim the platform records as such.
type DeviceKey struct {
	Signer  crypto.Signer
	Custody string
	// AppAttest, when set on a secure_enclave key, attaches Apple App Attest
	// evidence that the key is held in this Mac's Enclave. The platform
	// verifies it and only then records the custody as attested; without it
	// the custody stays claimed (judge docs/design/planned/macos-app-attest.md).
	AppAttest AppAttester
	// Warn tells the person running the ceremony something they should know
	// but that does not stop it: today, that this Mac's key will enroll as
	// claimed because it cannot use App Attest. Nil prints nothing.
	Warn func(msg string)
}

// AppAttester makes an App Attest attestation binding the device key to one
// enrollment request. The implementation is the signed cilock-enclave
// helper, which hashes the device key's public half with challenge itself:
// a caller cannot have it attest a hash of the caller's choosing.
type AppAttester interface {
	AppAttest(challenge []byte) (keyID, attestation []byte, err error)
}

// ErrAppAttestUnsupported is an AppAttester saying this Mac cannot use App
// Attest at all (an older macOS, or a helper without the entitlement). The
// ceremony then enrolls the key as claimed and warns; it never refuses.
// Any other AppAttester error refuses, so a transient failure is retried
// rather than silently enrolling a weaker key.
var ErrAppAttestUnsupported = errors.New("app attest is not available on this Mac")

// AppAttestUnsupportedWarning is what a Mac without App Attest is told.
const AppAttestUnsupportedWarning = "this Mac cannot attest its Secure Enclave key with Apple App Attest, " +
	"which needs macOS 27 or later and the signed cilock-enclave helper. The agent is enrolled with its key " +
	"custody recorded as claimed, not attested, and a policy that requires attested custody will not accept it. " +
	"Upgrade to macOS 27 and enroll again to get attested custody."

// appAttestChallengeDomain must equal the platform's (judge-api
// internal/oauth/device/agentenroll_appattest.go appAttestChallenge).
const appAttestChallengeDomain = "cilock-agent-enroll-app-attest-v1\x00"

// appAttestChallenge binds an attestation to this request's seal key and
// state, both fresh per request: SHA256(domain || seal_pub || 0 || state).
func appAttestChallenge(sealPub, state string) []byte {
	h := sha256.New()
	h.Write([]byte(appAttestChallengeDomain))
	h.Write([]byte(sealPub))
	h.Write([]byte{0})
	h.Write([]byte(state))
	return h.Sum(nil)
}

type agentEnrollApproval struct {
	Kind       string `json:"kind"`
	SealPub    string `json:"seal_pub"`
	State      string `json:"state"`
	Name       string `json:"name"`
	Repo       string `json:"repo,omitempty"`
	TTLSeconds int64  `json:"ttl_seconds"`
	Host       string `json:"host"`
	TenantID   string `json:"tenant_id,omitempty"`
	// ApproverEmail is omitted when unbound, so an unbound request stays
	// readable by a platform that predates the field (#25434).
	ApproverEmail string                     `json:"approver_email,omitempty"`
	DeviceKey     *agentEnrollApprovalDevice `json:"device_key,omitempty"`
	// Workload carries the pod's projected token; the platform verifies it and
	// stores the issuer, subject and ServiceAccount UID in its place.
	Workload *agentEnrollApprovalWorkload `json:"workload,omitempty"`
}

type agentEnrollApprovalWorkload struct {
	Token string `json:"token"`
}

// agentEnrollApprovalDevice is exactly what the platform admits: no
// thumbprint (it computes its own) and no attested flag (nothing the client
// says can make custody attested; only Apple's evidence, which the platform
// verifies, can).
type agentEnrollApprovalDevice struct {
	JWK     json.RawMessage `json:"jwk"`
	Custody string          `json:"custody"`
	Proof   string          `json:"proof,omitempty"`
	// AppAttest is outside the proof's payload, as Proof is: the platform
	// compares the request with both removed.
	AppAttest *agentEnrollApprovalAppAttest `json:"app_attest,omitempty"`
}

// agentEnrollApprovalAppAttest is the App Attest key's id and its CBOR
// attestation object, each standard base64 on the wire.
type agentEnrollApprovalAppAttest struct {
	KeyID       []byte `json:"key_id"`
	Attestation []byte `json:"attestation"`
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
	// Set by a platform that delivered a device-bound principal: the kind,
	// and the thumbprint of the key it registered.
	CredentialKind      string `json:"credential_kind"`
	DeviceKeyThumbprint string `json:"device_key_thumbprint"`
}

// DeviceEnroll runs the device-flow enrollment. It stores the delivered
// credential PENDING (exactly as the loopback callback does) and returns its
// identifiers; the caller then activates it with ActivateEnrolledAgent.
func DeviceEnroll(ctx context.Context, judgeURL string, params EnrollParams, prompt DevicePrompt) (*DeviceEnrollResult, error) {
	if prompt == nil {
		return nil, errors.New("device enrollment needs a prompt: a ceremony nobody is told about is a hang")
	}
	judgeURL = NormalizeURL(judgeURL)
	workloadToken, err := deviceEnrollPreflight(judgeURL, params)
	if err != nil {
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
	a := deviceEnrollApproval(seal.PublicKeyB64(), state, params)
	if workloadToken != "" {
		a.Workload = &agentEnrollApprovalWorkload{Token: workloadToken}
	}
	approval, thumbprint, err := signedDeviceEnrollApproval(a, params.DeviceKey)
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
		r, openErr := openDeviceDelivery(judgeURL, raw, state, seal, deliveryBinding{Tenant: params.Tenant, Approver: params.Approver}, thumbprint, params.WorkloadTokenFile)
		result = r
		return openErr
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// deviceEnrollPreflight is everything that refuses before a request: a
// cleartext platform (the device code and the ciphertext travel there), a
// store that would refuse the principal, and the tier's own checks. It
// answers the workload token, "" for any other tier.
func deviceEnrollPreflight(judgeURL string, params EnrollParams) (string, error) {
	if err := config.RequireSecurePlatformURL(judgeURL); err != nil {
		return "", err
	}
	if err := AgentStoreAdmitsNewAgent(judgeURL); err != nil {
		return "", err
	}
	if params.DeviceKey != nil {
		if err := AgentStoreAdmitsDeviceBound(); err != nil {
			return "", err
		}
	}
	if params.WorkloadTokenFile == "" {
		return "", nil
	}
	return workloadEnrollPreflight(params)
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
		if params.DeviceKey != nil || params.WorkloadTokenFile != "" {
			ttl = agentEnrollDefaultDeviceKeyTTL
		}
	}
	return agentEnrollApproval{
		Kind: agentEnrollKind, SealPub: sealPub, State: state, Name: name,
		Repo: params.Repo, TTLSeconds: int64(ttl / time.Second), Host: host, TenantID: params.Tenant,
		ApproverEmail: params.Approver,
	}
}

// signedDeviceEnrollApproval adds the device key and its proof of possession
// to a request, and returns the request's bytes and the key's RFC 7638
// thumbprint ("" without a key). The proof is a compact ES256 JWS over the
// request with the proof absent, which is what the platform re-derives and
// compares (judge-api internal/oauth/device unsignedAgentEnrollRequest).
func signedDeviceEnrollApproval(a agentEnrollApproval, dk *DeviceKey) ([]byte, string, error) {
	if dk == nil {
		b, err := json.Marshal(a)
		return b, "", err
	}
	if dk.Signer == nil || (dk.Custody != "tpm" && dk.Custody != "secure_enclave") {
		return nil, "", errors.New("a device key needs a signer and a custody of tpm or secure_enclave")
	}
	jwk, err := agentdevicekey.PublicJWK(dk.Signer.Public())
	if err != nil {
		return nil, "", err
	}
	thumbprint, err := agentdevicekey.Thumbprint(dk.Signer.Public())
	if err != nil {
		return nil, "", err
	}
	a.DeviceKey = &agentEnrollApprovalDevice{JWK: json.RawMessage(jwk), Custody: dk.Custody}
	payload, err := json.Marshal(a)
	if err != nil {
		return nil, "", err
	}
	if a.DeviceKey.Proof, err = agentdevicekey.SignCompactES256(dk.Signer, agentEnrollProofTyp, payload); err != nil {
		return nil, "", err
	}
	if a.DeviceKey.AppAttest, err = deviceAppAttest(dk, a.SealPub, a.State); err != nil {
		return nil, "", err
	}
	b, err := json.Marshal(a)
	return b, thumbprint, err
}

// deviceAppAttest returns the request's App Attest evidence, or nil for a key
// that enrolls claimed. A Secure Enclave key on a Mac that cannot use App
// Attest still enrolls, with a warning; any other attester failure refuses.
func deviceAppAttest(dk *DeviceKey, sealPub, state string) (*agentEnrollApprovalAppAttest, error) {
	if dk.Custody != "secure_enclave" {
		if dk.AppAttest != nil {
			return nil, errors.New("app attest evidence is for a secure_enclave key only")
		}
		return nil, nil
	}
	warn := func() {
		if dk.Warn != nil {
			dk.Warn(AppAttestUnsupportedWarning)
		}
	}
	if dk.AppAttest == nil {
		warn()
		return nil, nil
	}
	keyID, attestation, err := dk.AppAttest.AppAttest(appAttestChallenge(sealPub, state))
	if errors.Is(err, ErrAppAttestUnsupported) {
		warn()
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("app attest: %w", err)
	}
	return &agentEnrollApprovalAppAttest{KeyID: keyID, Attestation: attestation}, nil
}

// deliveryBinding is what a device delivery must match: the bound tenant and
// the bound approver's email, each "" when unbound.
type deliveryBinding struct {
	Tenant, Approver string
}

// openDeviceDelivery checks and opens a successful poll's body, then stores
// the credential pending. Refusal-first: nothing is stored unless the body is
// an enrollment delivery naming an identity, in the bound tenant, that opens
// under this ceremony's key and state. With a device key (thumbprint set) the
// delivery must be of exactly that key and carry nothing to open.
func openDeviceDelivery(judgeURL string, raw []byte, state string, seal *enrollSealKey, bound deliveryBinding, thumbprint, workloadFile string) (*DeviceEnrollResult, error) {
	boundTenant := bound.Tenant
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
	// The platform already refused any other approver; this holds a platform
	// that did not to the same answer. An unnamed approver is not a match.
	if bound.Approver != "" && !strings.EqualFold(strings.TrimSpace(d.Email), bound.Approver) {
		return nil, fmt.Errorf("the enrollment was approved by %q, not %s, the approver this command bound; nothing was stored", d.Email, bound.Approver)
	}
	expiresAt, err := parseCallbackExpiry(d.ExpiresAt)
	if err != nil {
		return nil, errors.New("the enrollment delivery carries an unreadable expires_at; nothing was stored")
	}
	cred := AgentCredential{PlatformURL: judgeURL, TenantID: d.TenantID, AgentID: d.AgentID, ExpiresAt: expiresAt}
	if err := deliveredCredential(&cred, d, state, seal, thumbprint, workloadFile); err != nil {
		return nil, err
	}
	// PENDING, beside whatever is active; ActivateEnrolledAgent promotes it
	// only once the platform has redeemed it.
	if err := SavePendingAgent(cred); err != nil {
		return nil, fmt.Errorf("store the enrolled agent credential: %w", err)
	}
	cred.RefreshCredential = ""
	return &DeviceEnrollResult{Cred: &cred, TenantName: d.TenantName, ApproverEmail: d.Email}, nil
}

// deliveredCredential fills in what the delivery carries for the tier this
// ceremony asked for. With a device key (thumbprint set) the platform must have
// registered exactly that key and delivered nothing to open; a bearer ceremony
// refuses any other tier and opens the sealed credential.
func deliveredCredential(cred *AgentCredential, d agentEnrollDelivery, state string, seal *enrollSealKey, thumbprint, workloadFile string) error {
	switch {
	case workloadFile != "":
		// A workload principal: the pod's token is the credential, so nothing
		// is delivered to open and no key was registered.
		if d.CredentialKind != CredentialKindWorkload {
			return fmt.Errorf("the platform delivered a %q principal, not the workload principal this command asked for; nothing was stored", d.CredentialKind)
		}
		if d.SealedCredential != "" || d.EphemeralPub != "" || d.DeviceKeyThumbprint != "" {
			return errors.New("the platform delivered a credential or key for a workload principal, which has neither; nothing was stored")
		}
		cred.CredentialKind, cred.WorkloadTokenFile = CredentialKindWorkload, workloadFile
	case thumbprint != "":
		// The platform registered a key; it must be this one, and a device-bound
		// principal has no credential to deliver.
		if d.CredentialKind != CredentialKindDeviceKey || d.DeviceKeyThumbprint != thumbprint {
			return fmt.Errorf("the platform delivered a %q principal for key %q, not the device key this command registered (%s); nothing was stored",
				d.CredentialKind, d.DeviceKeyThumbprint, thumbprint)
		}
		if d.SealedCredential != "" || d.EphemeralPub != "" {
			return errors.New("the platform delivered a credential for a device-bound principal, which has none; nothing was stored")
		}
		cred.CredentialKind, cred.DeviceKeyThumbprint = CredentialKindDeviceKey, thumbprint
	case d.CredentialKind != "" && d.CredentialKind != "bearer":
		return fmt.Errorf("the platform delivered a %q principal to a bearer enrollment; nothing was stored", d.CredentialKind)
	default:
		credential, openErr := seal.openSealedCredential(d.EphemeralPub, d.SealedCredential, state)
		if openErr != nil {
			return errors.New("the sealed credential could not be opened; nothing was stored")
		}
		cred.RefreshCredential = credential
	}
	return nil
}
