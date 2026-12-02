// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
)

// The device-bound (tier B) half of the credential exchange. The platform side
// is judge-api cmd/server/cmd/handlers_agent_exchange_device.go: a
// device-bound principal holds no bearer, so each exchange
//
//  1. GETs a single-use nonce from /api/agent/exchange-nonce?tenant_id=&agent_id=
//     (it lives 60 seconds and is stored per tenant and principal);
//  2. signs a compact ES256 JWS, typ dpop+jwt, over {nonce, htm, htu, iat,
//     agent_id} with the key the enrollment registered;
//  3. POSTs {tenant_id, agent_id, nonce, proof} to the exchange.
//
// The answer is then held to every check a bearer exchange's is. The key only
// ever signs this proof: evidence, policies and pushes are still signed by the
// short-lived keyless certificate the exchange yields
// (docs/architecture/pushgate-agent-policy-contract.md, "Agent principal").
const (
	agentExchangeNoncePath = "/api/agent/exchange-nonce"
	// agentExchangeProofTyp is the only typ the platform admits on the proof
	// (checkAgentProofHeader).
	agentExchangeProofTyp = "dpop+jwt"
	// maxAgentExchangeNonceLen bounds what is accepted as a nonce. The
	// platform's is 43 characters (32 random bytes, unpadded base64url).
	maxAgentExchangeNonceLen = 256

	// agentFieldTenantID and agentFieldAgentID name the principal on both
	// doors: the nonce query and the exchange body.
	agentFieldTenantID = "tenant_id"
	agentFieldAgentID  = "agent_id"
)

// AgentDeviceKeyOpener opens the device key a device-bound principal enrolled
// with. The tier B key lane sets it (the TPM key, internal/agentdevicekey);
// the exchange needs only a crypto.Signer. closeKey releases the key and may
// be nil. A nil opener means this build cannot reach a device key, and every
// device-bound exchange refuses with ErrNoAgentDeviceKey.
var AgentDeviceKeyOpener func(cred AgentCredential) (signer crypto.Signer, closeKey func(), err error)

// ErrNoAgentDeviceKey refuses a device-bound exchange this cilock has no way
// to sign. It is not a platform refusal, so the stored entry is kept.
var ErrNoAgentDeviceKey = errors.New("this agent principal is device-bound, and this cilock has no device key opener to sign its exchange nonce")

// deviceExchangeProof returns the nonce and proof a device-bound exchange
// presents at endpoint. The key is opened and matched to the enrollment
// BEFORE anything is sent, so a missing or wrong key costs no round trip and
// never spends a nonce.
func deviceExchangeProof(platformURL, endpoint string, cred AgentCredential) (nonce, proof string, err error) {
	signer, closeKey, err := openAgentDeviceKey(cred)
	if err != nil {
		return "", "", err
	}
	defer closeKey()
	if nonce, err = fetchAgentExchangeNonce(platformURL, cred); err != nil {
		return "", "", err
	}
	if proof, err = signAgentExchangeProof(signer, endpoint, nonce, cred.AgentID, "", time.Now()); err != nil {
		return "", "", err
	}
	return nonce, proof, nil
}

// openAgentDeviceKey opens the key and requires it to be the one this
// principal enrolled: a P-256 key whose RFC 7638 thumbprint is the stored
// one. The platform would refuse any other key's proof anyway; checking here
// names the cause instead of the uniform 401.
func openAgentDeviceKey(cred AgentCredential) (crypto.Signer, func(), error) {
	if AgentDeviceKeyOpener == nil {
		return nil, nil, ErrNoAgentDeviceKey
	}
	signer, closeKey, err := AgentDeviceKeyOpener(cred)
	if err != nil {
		return nil, nil, fmt.Errorf("opening the agent device key: %w", err)
	}
	if closeKey == nil {
		closeKey = func() {}
	}
	if signer == nil {
		closeKey()
		return nil, nil, errors.New("opening the agent device key: the opener returned no key")
	}
	thumb, err := agentdevicekey.Thumbprint(signer.Public())
	if err != nil {
		closeKey()
		return nil, nil, fmt.Errorf("the agent device key cannot sign an ES256 proof: %w", err)
	}
	if thumb != cred.DeviceKeyThumbprint {
		closeKey()
		return nil, nil, fmt.Errorf("the device key on this machine (thumbprint %s) is not the one agent %s enrolled (thumbprint %s)",
			thumb, cred.AgentID, cred.DeviceKeyThumbprint)
	}
	return signer, closeKey, nil
}

// fetchAgentExchangeNonce GETs one nonce for this tenant and principal. Any
// answer but a 200 carrying a well-formed nonce is an error, and none of them
// is a platform verdict on the principal: the nonce door never refuses one
// (it answers the same shape for every well-formed request), so nothing here
// may discard a stored entry.
func fetchAgentExchangeNonce(platformURL string, cred AgentCredential) (string, error) {
	endpoint := strings.TrimRight(NormalizeURL(platformURL), "/") + agentExchangeNoncePath
	query := url.Values{agentFieldTenantID: {cred.TenantID}, agentFieldAgentID: {cred.AgentID}}
	// A dropped connection (a pod stopped mid-rollout answers "unexpected EOF",
	// before the headers or partway through the body) is asked again: the GET
	// is idempotent, carries no credential, and comes before any exchange, so
	// a second ask cannot spend or rotate anything. A timeout keeps its type
	// for the exchange's own retry loop, and an HTTP answer is the platform's
	// and is not repeated here.
	var nonce string
	var err error
	for attempt, delay := range agentNonceRetryDelays {
		if attempt != 0 {
			time.Sleep(delay)
		}
		nonce, err = fetchAgentExchangeNonceOnce(endpoint, query)
		if err == nil || !droppedConnection(err) {
			break
		}
	}
	return nonce, err
}

// fetchAgentExchangeNonceOnce is one GET of the nonce, read to the end.
func fetchAgentExchangeNonceOnce(endpoint string, query url.Values) (string, error) {
	req, err := http.NewRequest(http.MethodGet, endpoint+"?"+query.Encode(), nil)
	if err != nil {
		return "", fmt.Errorf("build agent exchange nonce request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := agentExchangeClient.Do(req)
	if err != nil {
		wrapped := fmt.Errorf("agent exchange nonce at %s: %w", endpoint, err)
		var networkError net.Error
		if errors.As(err, &networkError) && networkError.Timeout() {
			return "", &agentExchangeTransportTimeout{err: wrapped}
		}
		return "", wrapped
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort cleanup
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024)) //nolint:errcheck // diagnostic only
		err := fmt.Errorf("agent exchange nonce refused by %s (HTTP %d): %q", endpoint, resp.StatusCode, strings.TrimSpace(string(msg)))
		if resp.StatusCode == http.StatusTooManyRequests { // the exchange's own budget (routes.go): a throttle, as there
			return "", &agentThrottledError{err: err, retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"))}
		}
		return "", err
	}
	var out struct {
		Nonce string `json:"nonce"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out); err != nil {
		return "", fmt.Errorf("decode agent exchange nonce response: %w", err)
	}
	if !wellFormedNonce(out.Nonce) {
		return "", fmt.Errorf("the platform answered an agent exchange nonce that is empty, longer than %d characters, or not base64url", maxAgentExchangeNonceLen)
	}
	return out.Nonce, nil
}

// agentNonceRetryDelays paces the nonce GET's attempts: the first at once,
// then the exchange loop's own spacing.
var agentNonceRetryDelays = []time.Duration{0, 250 * time.Millisecond, 750 * time.Millisecond}

// droppedConnection reports a connection that closed or reset before an
// answer, the failure a stopped pod gives, and nothing else.
func droppedConnection(err error) bool {
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)
}

// wellFormedNonce admits a non-empty, bounded base64url string. The nonce is
// signed into the proof and quoted back in errors, so nothing else is taken.
func wellFormedNonce(n string) bool {
	if n == "" || len(n) > maxAgentExchangeNonceLen {
		return false
	}
	for _, r := range n {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// signAgentExchangeProof signs the claims the platform checks
// (checkAgentProofClaims): the nonce it issued, htm POST, htu the exchange
// URL this request goes to, iat now, and the principal's id. htu is the
// endpoint the POST is actually sent to; the platform compares its scheme and
// host with its own public base URL, so a proof for one platform never
// redeems at another. digest is set only for a door whose proof commits to
// its body (the federation door); the exchange's proof carries none.
func signAgentExchangeProof(signer crypto.Signer, htu, nonce, agentID, digest string, now time.Time) (string, error) {
	payload, err := json.Marshal(struct {
		Nonce   string `json:"nonce"`
		Htm     string `json:"htm"`
		Htu     string `json:"htu"`
		Iat     int64  `json:"iat"`
		AgentID string `json:"agent_id"`
		Digest  string `json:"digest,omitempty"`
	}{nonce, http.MethodPost, htu, now.Unix(), agentID, digest})
	if err != nil {
		return "", fmt.Errorf("build agent exchange proof: %w", err)
	}
	proof, err := agentdevicekey.SignCompactES256(signer, agentExchangeProofTyp, payload)
	if err != nil {
		return "", fmt.Errorf("sign agent exchange proof: %w", err)
	}
	return proof, nil
}
