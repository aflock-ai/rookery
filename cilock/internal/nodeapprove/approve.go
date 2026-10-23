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

// Package nodeapprove asks a tenant owner or admin to approve this TPM's
// endorsement key through the platform's RFC 8628 device flow, as the
// cilock-node client, and waits for the answer. The wait is bounded by the
// code's lifetime and nothing else, and it resumes: the pending request is
// saved before its code is shown, so an interrupted setup polls the same code
// when it runs again (docs/design/planned/node-approval-device-flow.md §3).
package nodeapprove

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/config"
)

// The client contract of §3. Kind names what the approval object describes;
// the platform parses the object strictly, so nothing beyond it is sent.
const (
	ClientID = "cilock-node"
	Scope    = "node:approve"
	Kind     = "cilock.node-approve.v1"

	codePath  = "/oauth/device/code"
	tokenPath = "/oauth/device/token" //nolint:gosec // G101 false positive: a URL path, not a credential.
	grantType = "urn:ietf:params:oauth:grant-type:device_code"

	// approvedType is the 200 answer's token_type: an approval, not a credential.
	approvedType = "node-approval"
	// slowDownSeconds is RFC 8628 §3.5's increment, kept for every later poll.
	slowDownSeconds = 5
	// maxBackoffSeconds caps the wait between polls while the platform is failing.
	maxBackoffSeconds = 60
)

// Evidence is what the request carries about this machine. EKPublicDER is the
// EK's DER SubjectPublicKeyInfo; EKCertDER is its certificate when the TPM
// holds one, and absent otherwise.
type Evidence struct {
	TenantID    string
	EKPublicDER []byte
	EKCertDER   []byte
	Host        string
	OS          string
}

// Approval is the platform's 200 answer: the allowlist row a human signed.
// No credential comes with it; registration proves the TPM separately.
type Approval struct {
	TokenType      string `json:"token_type"`
	TenantID       string `json:"tenant_id"`
	TenantName     string `json:"tenant_name"`
	ApprovalID     string `json:"approval_id"`
	EKSPKISHA256   string `json:"ek_spki_sha256"`
	ApprovalGitoid string `json:"approval_gitoid"`
}

// ErrDenied is the approver saying no, or the ceremony refusing. It is a
// decision: setup reports it and stops, it does not suggest a retry.
var ErrDenied = errors.New("the approval was denied")

// ErrExpired is a code nobody approved in its lifetime. Running setup again
// opens a new request.
var ErrExpired = errors.New("nobody approved this TPM before the code expired; run cilock node setup again to get a new code")

// Client talks to one platform. Now and After are the clock, nil meaning the
// real one; tests drive both. HTTP, when nil, is a 30 second client that
// follows only same-origin redirects.
type Client struct {
	BaseURL string
	HTTP    *http.Client
	Now     func() time.Time
	After   func(time.Duration) <-chan time.Time
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) after(d time.Duration) <-chan time.Time {
	if c.After != nil {
		return c.After(d)
	}
	return time.After(d)
}

// Wait returns this TPM's approval. It resumes the pending request in dir
// when it is unexpired and names this EK, and otherwise opens a new one,
// saves it, and only then calls prompt with it. A cancelled ctx returns
// ctx.Err() and leaves the saved request for the next run. A denial, an
// expiry or any other terminal answer removes it.
func (c *Client) Wait(ctx context.Context, dir string, ev Evidence, prompt func(Pending)) (*Approval, error) {
	if err := config.RequireSecurePlatformURL(c.BaseURL); err != nil {
		return nil, err
	}
	if _, err := x509.ParsePKIXPublicKey(ev.EKPublicDER); err != nil {
		return nil, fmt.Errorf("the endorsement key is not a DER public key: %w", err)
	}
	sum := sha256.Sum256(ev.EKPublicDER)
	p, err := c.open(ctx, dir, ev, hex.EncodeToString(sum[:]))
	if err != nil {
		return nil, err
	}
	prompt(*p)
	a, err := c.poll(ctx, p, ev.TenantID)
	if err != nil && ctx.Err() == nil {
		// Terminal: re-polling this code cannot start succeeding.
		err = errors.Join(err, clearPending(dir))
	}
	return a, err
}

// open resumes the saved request when it is unexpired and names this EK, and
// otherwise asks for a new one and saves it whole before anyone sees it.
func (c *Client) open(ctx context.Context, dir string, ev Evidence, ekSum string) (*Pending, error) {
	p, err := loadPending(dir)
	if err != nil {
		return nil, err
	}
	if c.resumable(p, ev, ekSum) {
		return p, nil
	}
	if err := clearPending(dir); err != nil {
		return nil, err
	}
	if p, err = c.request(ctx, ev, ekSum); err != nil {
		return nil, err
	}
	return p, savePending(dir, p)
}

// resumable reports whether the saved request is this run's: the same EK,
// platform and tenant, unexpired, and still fit to show. Anything else
// starts a new request rather than polling or showing an old one.
func (c *Client) resumable(p *Pending, ev Evidence, ekSum string) bool {
	return p != nil && p.EKSPKISHA256 == ekSum && p.Platform == c.BaseURL && p.TenantID == ev.TenantID &&
		c.now().Before(p.ExpiresAt) && c.checkShown(p.UserCode, p.VerificationURI) == nil
}

// Clear forgets the pending request once the approval has been used.
func Clear(dir string) error { return clearPending(dir) }

type codeResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

func (c *Client) request(ctx context.Context, ev Evidence, ekSum string) (*Pending, error) {
	approval := map[string]string{
		"kind":              Kind,
		"tenant_id":         ev.TenantID,
		"ek_public_der_b64": base64.StdEncoding.EncodeToString(ev.EKPublicDER),
		"host":              ev.Host,
		"os":                ev.OS,
	}
	if len(ev.EKCertDER) > 0 {
		approval["ek_cert_der_b64"] = base64.StdEncoding.EncodeToString(ev.EKCertDER)
	}
	body, err := json.Marshal(map[string]any{"client_id": ClientID, "scope": Scope, "approval": approval})
	if err != nil {
		return nil, err
	}
	raw, status, err := c.post(ctx, codePath, body)
	if err != nil {
		return nil, fmt.Errorf("asking %s for an approval code: %w", c.BaseURL, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("asking %s for an approval code: %w", c.BaseURL, answerError(status, raw))
	}
	var cr codeResponse
	if err := json.Unmarshal(raw, &cr); err != nil {
		return nil, fmt.Errorf("decoding the approval code: %w", err)
	}
	if cr.DeviceCode == "" || cr.UserCode == "" || cr.VerificationURI == "" || cr.ExpiresIn <= 0 {
		return nil, errors.New("the platform answered an approval request without a code, a page or a lifetime")
	}
	if err := c.checkShown(cr.UserCode, cr.VerificationURI); err != nil {
		return nil, err
	}
	return &Pending{
		DeviceCode: cr.DeviceCode, UserCode: cr.UserCode, VerificationURI: cr.VerificationURI,
		ExpiresAt:    c.now().Add(time.Duration(cr.ExpiresIn) * time.Second),
		EKSPKISHA256: ekSum, Interval: cr.Interval, Platform: c.BaseURL, TenantID: ev.TenantID,
	}, nil
}

// userCodeRE is the shape of a code a human reads off the terminal and types.
var userCodeRE = regexp.MustCompile(`^[A-Z0-9]{4,8}(-[A-Z0-9]{4,8})?$`)

// checkShown vets the two strings setup prints for a person to act on. The
// code must be a plain code, so no terminal control bytes reach the screen,
// and the page must be on the platform setup asked: an answer that sends the
// approver to another origin is refused, not shown.
func (c *Client) checkShown(userCode, page string) error {
	if !userCodeRE.MatchString(userCode) {
		return fmt.Errorf("the platform answered user code %q, which is not a code a person can type", userCode)
	}
	base, err := url.Parse(c.BaseURL)
	if err != nil {
		return err
	}
	u, err := url.Parse(page)
	if err != nil || u.Scheme != base.Scheme || u.Host != base.Host || u.User != nil || u.String() != page {
		return fmt.Errorf("the platform answered verification page %q, which is not on %s", page, base.Scheme+"://"+base.Host)
	}
	return nil
}

// poll asks every interval until an answer ends the wait or the code
// expires. A failing platform (no answer, 429, 5xx) is not an answer: the
// wait backs off, doubling up to a minute but never below the platform's
// interval, and the expiry still ends it.
func (c *Client) poll(ctx context.Context, p *Pending, tenantID string) (*Approval, error) {
	body, err := json.Marshal(map[string]string{"grant_type": grantType, "device_code": p.DeviceCode, "client_id": ClientID})
	if err != nil {
		return nil, err
	}
	interval := p.Interval
	if interval <= 0 {
		interval = 5
	}
	wait := interval
	for {
		// Never sleep past the code's lifetime: the expiry, not the cadence,
		// is what ends the wait.
		left := p.ExpiresAt.Sub(c.now())
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.after(min(time.Duration(wait)*time.Second, max(left, 0))):
		}
		raw, status, err := c.pollOnce(ctx, p, body)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, ErrExpired) {
			return nil, err
		}
		if err != nil || status == http.StatusTooManyRequests || status >= http.StatusInternalServerError {
			// Back off, but never below the interval the platform asked for.
			wait = max(min(wait*2, maxBackoffSeconds), interval)
			continue
		}
		next, a, err := answer(status, raw, p.EKSPKISHA256, tenantID)
		if a != nil || err != nil {
			return a, err
		}
		interval += next
		wait = interval
	}
}

// pollOnce asks once, within what is left of the code's lifetime. Any answer
// that lands after the code expired, an approval included, is ErrExpired:
// the wait is bounded by the lifetime and nothing else.
func (c *Client) pollOnce(ctx context.Context, p *Pending, body []byte) ([]byte, int, error) {
	left := p.ExpiresAt.Sub(c.now())
	if left <= 0 {
		return nil, 0, ErrExpired
	}
	rctx, cancel := context.WithTimeout(ctx, left)
	defer cancel()
	raw, status, err := c.post(rctx, tokenPath, body)
	if !c.now().Before(p.ExpiresAt) || (err != nil && rctx.Err() != nil && ctx.Err() == nil) {
		return nil, 0, ErrExpired
	}
	return raw, status, err
}

// answer reads one poll's reply: the approval, a terminal error, or how many
// seconds to add to the interval before asking again.
func answer(status int, raw []byte, ekSum, tenantID string) (int, *Approval, error) {
	if status == http.StatusOK {
		a, err := decodeApproval(raw, ekSum, tenantID)
		return 0, a, err
	}
	var oe oauthError
	if json.Unmarshal(raw, &oe) != nil || oe.Code == "" {
		return 0, nil, answerError(status, raw)
	}
	switch oe.Code {
	case "authorization_pending":
		return 0, nil, nil
	case "slow_down":
		return slowDownSeconds, nil, nil
	case "access_denied":
		if oe.Description != "" {
			return 0, nil, fmt.Errorf("%w: %s", ErrDenied, oe.Description)
		}
		return 0, nil, ErrDenied
	case "expired_token":
		return 0, nil, ErrExpired
	default:
		return 0, nil, &oe
	}
}

// decodeApproval accepts an approval only for the EK this request carried
// and the tenant it named: an answer about other bytes approves nothing here.
func decodeApproval(raw []byte, ekSum, tenantID string) (*Approval, error) {
	var a Approval
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("decoding the approval: %w", err)
	}
	switch {
	case a.TokenType != approvedType:
		return nil, fmt.Errorf("the platform answered token_type %q, not %q", a.TokenType, approvedType)
	case a.EKSPKISHA256 != ekSum:
		return nil, fmt.Errorf("the platform approved EK %q, but this TPM's EK is %s", a.EKSPKISHA256, ekSum)
	case a.TenantID == "" || (tenantID != "" && a.TenantID != tenantID):
		return nil, fmt.Errorf("the platform approved this TPM in tenant %q, not the requested %q", a.TenantID, tenantID)
	case a.ApprovalID == "":
		return nil, errors.New("the platform approved this TPM without naming the approval")
	}
	return &a, nil
}

type oauthError struct {
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *oauthError) Error() string {
	if e.Description != "" {
		return e.Code + ": " + e.Description
	}
	return e.Code
}

func answerError(status int, raw []byte) error {
	var oe oauthError
	if json.Unmarshal(raw, &oe) == nil && oe.Code != "" {
		return &oe
	}
	s := strings.TrimSpace(string(raw))
	if len(s) > 256 {
		s = s[:256] + "..."
	}
	return fmt.Errorf("answered %d: %s", status, s)
}

func (c *Client) post(ctx context.Context, path string, body []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BaseURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second, CheckRedirect: config.SameOriginRedirect}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return raw, resp.StatusCode, err
}
