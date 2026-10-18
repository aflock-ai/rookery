// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
)

// Redeeming a Pushgate setup link (#11944): the link names one repository on
// the platform-discovered Pushgate origin, and a POST of its two values to
// that origin returns the repository's push credential. Every field of the
// answer is checked before any of it is stored or written. `cilock pushgate
// connect` is the only caller.

const maxPushgateRedeemBody = 64 << 10

var (
	pushgateConnectHTTPClient = &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// The setup token is a bearer capability: never resend it elsewhere.
			return http.ErrUseLastResponse
		},
	}
	// lookupEnrolledAgent reads the enrolled agent for the platform.
	lookupEnrolledAgent = auth.LookupAgent
)

// pushgateSetupLink is a parsed setup link: the repository it names and the
// two values the redemption POST carries.
type pushgateSetupLink struct {
	owner, repo  string
	agent, setup string
	redeemURL    string
}

// parsePushgateSetupLink accepts exactly
// <trusted origin>/gh/<owner>/<repo>/agent-setup/prompt.md?agent=..&setup=..
// and nothing else: a link on another origin is refused before a byte is sent.
func parsePushgateSetupLink(raw string, trusted *url.URL) (pushgateSetupLink, error) {
	var l pushgateSetupLink
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" ||
		!platformconfig.SameOrigin(u.String(), trusted.String()) {
		return l, errors.New("the setup link is not on the platform's discovered Pushgate origin; nothing was sent")
	}
	owner, repo, ok := setupLinkRepository(u.EscapedPath())
	if !ok {
		return l, errors.New("the link is not a Pushgate setup link (…/gh/<owner>/<repo>/agent-setup/prompt.md); nothing was sent")
	}
	agent, setup, ok := setupLinkQuery(u.RawQuery)
	if !ok {
		return l, errors.New("the setup link must carry exactly one agent and one setup value; nothing was sent")
	}
	redeem := *trusted
	redeem.Path = "/gh/" + owner + "/" + repo + "/agent-setup/redeem"
	redeem.RawPath, redeem.RawQuery = "", ""
	return pushgateSetupLink{owner: owner, repo: repo, agent: agent, setup: setup, redeemURL: redeem.String()}, nil
}

// setupLinkRepository reads owner and repo from /gh/<owner>/<repo>/agent-setup/prompt.md.
func setupLinkRepository(escapedPath string) (owner, repo string, ok bool) {
	parts := strings.Split(escapedPath, "/")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "gh" || parts[4] != "agent-setup" || parts[5] != "prompt.md" {
		return "", "", false
	}
	if !validGitHubName(parts[2]) || !validGitHubName(parts[3]) {
		return "", "", false
	}
	return parts[2], parts[3], true
}

// setupLinkQuery requires exactly one agent and one setup value, and nothing else.
func setupLinkQuery(rawQuery string) (agent, setup string, ok bool) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil || len(q) != 2 || len(q["agent"]) != 1 || len(q["setup"]) != 1 {
		return "", "", false
	}
	agent, setup = q.Get("agent"), q.Get("setup")
	return agent, setup, credentialFieldSafe(agent) && credentialFieldSafe(setup)
}

// validGitHubName is GitHub's owner and repository alphabet.
func validGitHubName(s string) bool {
	return s != "" && len(s) <= 100 && s != "." && s != ".." && allowedIdentifierRunes(s, "._-")
}

// pushgateRedemption is the redemption route's answer.
type pushgateRedemption struct {
	Credential   string `json:"credential"`
	CredentialID string `json:"credential_id"`
	ConnectionID string `json:"connection_id"`
	RepositoryID string `json:"repository_id"`
	PushURL      string `json:"push_url"`
	Delivery     bool   `json:"delivery"`
	// TenantID is the tenant that owns the connection (#11995). Absent from a
	// Pushgate that predates it.
	TenantID string `json:"tenant_id"`
}

// String keeps the credential out of any accidental %v.
func (r pushgateRedemption) String() string {
	return fmt.Sprintf("redemption{credential_id=%s connection_id=%s repository_id=%s push_url=%s delivery=%t tenant_id=%s}",
		r.CredentialID, r.ConnectionID, r.RepositoryID, r.PushURL, r.Delivery, r.TenantID)
}

func redeemPushgateSetupLink(ctx context.Context, link pushgateSetupLink) (pushgateRedemption, error) {
	var r pushgateRedemption
	body, err := json.Marshal(map[string]string{"agent": link.agent, "setup": link.setup})
	if err != nil {
		return r, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, link.redeemURL, bytes.NewReader(body))
	if err != nil {
		return r, errors.New("could not build the redemption request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := pushgateConnectHTTPClient.Do(req)
	if err != nil {
		return r, errors.New("could not reach Pushgate to redeem the setup link")
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPushgateRedeemBody+1))
	if err != nil || len(data) > maxPushgateRedeemBody {
		return r, errors.New("the Pushgate redemption answer could not be read")
	}
	if resp.StatusCode != http.StatusOK {
		var refusal struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &refusal)
		msg := fmt.Sprintf("Pushgate did not redeem the setup link (HTTP %d)", resp.StatusCode)
		if text := printableText(refusal.Error, 300); text != "" {
			msg += ": " + text
		}
		return r, errors.New(msg + "; ask your human for a fresh setup link")
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return pushgateRedemption{}, errors.New("the Pushgate redemption answer is not the expected JSON")
	}
	return r, nil
}

// printableText keeps a server's message to printable ASCII, bounded.
func printableText(s string, limit int) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= limit {
			break
		}
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// validateRedemption checks every field connect will use before any of them
// is stored or written: the push URL must be the credential-less gate URL of
// the repository the link named, on the trusted origin.
func validateRedemption(r pushgateRedemption, link pushgateSetupLink, trusted *url.URL) (*url.URL, error) {
	if !usableCredential(r.Credential) {
		return nil, errors.New("the Pushgate redemption answer carries no usable credential")
	}
	if !decimalID(r.RepositoryID) || !nonEmptyField(r.CredentialID) || !nonEmptyField(r.ConnectionID) {
		return nil, errors.New("the Pushgate redemption answer is missing its repository or credential identity")
	}
	if r.TenantID != "" && !validTenantID(r.TenantID) {
		return nil, errors.New("the Pushgate redemption answer names a malformed tenant")
	}
	u, err := url.Parse(r.PushURL)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		!platformconfig.SameOrigin(u.String(), trusted.String()) {
		return nil, errors.New("the Pushgate push URL is not on the discovered Pushgate origin")
	}
	if !pushURLNamesRepository(u.EscapedPath(), link) {
		return nil, errors.New("the Pushgate push URL names a different repository than the setup link")
	}
	if _, err := auth.PushgateCredentialKeyFromURL(u.String()); err != nil {
		return nil, errors.New("the Pushgate push URL is not a repository URL the credential store accepts")
	}
	return u, nil
}

func usableCredential(c string) bool {
	return len(c) >= 16 && len(c) <= 512 && credentialFieldSafe(c) && !strings.ContainsAny(c, " \t")
}

func nonEmptyField(v string) bool { return v != "" && credentialFieldSafe(v) }

// validTenantID is a platform tenant id: a UUID in production, and never more
// than an identifier, since it is stored and printed in a warning.
func validTenantID(s string) bool {
	return len(s) <= 64 && !strings.HasPrefix(s, "-") && allowedIdentifierRunes(s, "-_")
}

// pushURLNamesRepository requires /gh/<owner>/<repo>.git for the link's
// repository. The row's canonical name may differ in case from the link
// (GitHub names are case-insensitive); it must not differ in anything else.
func pushURLNamesRepository(escapedPath string, link pushgateSetupLink) bool {
	parts := strings.Split(escapedPath, "/")
	if len(parts) != 4 || parts[0] != "" || parts[1] != "gh" || !strings.HasSuffix(parts[3], ".git") {
		return false
	}
	return strings.EqualFold(parts[2], link.owner) && strings.EqualFold(strings.TrimSuffix(parts[3], ".git"), link.repo)
}

func decimalID(s string) bool {
	if s == "" || len(s) > 19 || s[0] == '0' {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// checkEnrolledScope refuses a repository the enrolled agent's listed scope
// does not name: the enrollment and the push credential must agree. An agent
// store cilock cannot read is a refusal, not an absence.
func checkEnrolledScope(platformURL, repositoryID string) error {
	agent, err := lookupEnrolledAgent(platformURL)
	if err != nil {
		return errors.New("could not read the enrolled agent store to check its repository scope; nothing was stored")
	}
	if agent == nil || agent.Scope == nil || agent.Scope.Mode != auth.AgentScopeListed {
		return nil
	}
	for _, r := range agent.Scope.Repositories {
		if r.ID == repositoryID {
			return nil
		}
	}
	return fmt.Errorf("the enrolled agent's repository scope does not include repository %s; nothing was stored", repositoryID)
}

// resolveConnectOrigin picks the platform as status does and returns the
// Pushgate origin its discovery names: the only origin a link may be on.
func resolveConnectOrigin(platformURL string) (string, *url.URL, error) {
	if platformURL == "" {
		platformURL = auth.ActivePlatformURL()
	}
	if platformURL == "" {
		platformURL = platformconfig.DefaultPlatformURL
	}
	if err := platformconfig.RequireSecurePlatformURL(platformURL); err != nil {
		return "", nil, errors.New("invalid selected platform URL")
	}
	origin, err := discoverPushgateOrigin(platformURL)
	if err != nil {
		return "", nil, errors.New("could not discover the Pushgate origin from the selected platform; nothing was sent")
	}
	trusted, err := parseTrustedPushgateOrigin(origin)
	if err != nil {
		return "", nil, err
	}
	return platformURL, trusted, nil
}
