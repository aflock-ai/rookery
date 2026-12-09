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

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
)

// An enrolled agent asks for a policy publish with its own credential
// (docs/design/agent-requested-policy-publish.md §7, testifysec/judge#13195).
// The agent never signs: it mints a short-lived ceremony bearer at the
// platform's door, hydrates with it, opens a policy-release ceremony, prints
// the approve URL and digest for its human, and waits. An OWNER or ADMIN
// signs on the platform's page with a bound touch; the release lands Off.
// The login session is never consulted on this path and never a fallback.

const (
	agentCeremonyTokenPath = "/api/agent/ceremony-token" //nolint:gosec // G101 false positive: a route path, not a credential
	ceremoniesPath         = "/api/ceremonies"
	agentCeremonyKind      = "policy-release"

	ceremonyPending = "pending"
	ceremonySigning = "signing"
	ceremonySigned  = "signed"
	ceremonyRefused = "refused"
	ceremonyExpired = "expired"
)

// agentCeremonyPollInterval is how often the agent asks whether its human has
// signed. A variable so tests do not wait.
var agentCeremonyPollInterval = 3 * time.Second

// errCeremonyBearerRejected is a 401 from a ceremony route: the bearer
// lapsed, and the poll may mint one more.
var errCeremonyBearerRejected = errors.New("the platform no longer accepts this ceremony bearer")

// ceremonyView mirrors the platform's GET/POST /api/ceremonies answer.
type ceremonyView struct {
	ID            string         `json:"id"`
	Kind          string         `json:"kind"`
	Status        string         `json:"status"`
	TenantID      string         `json:"tenant_id"`
	PayloadType   string         `json:"payload_type"`
	SubjectSHA256 string         `json:"subject_sha256"`
	Summary       []string       `json:"summary"`
	ExpiresAt     time.Time      `json:"expires_at"`
	ApprovePath   string         `json:"approve_path"`
	SignerEmail   string         `json:"signer_email,omitempty"`
	ACR           string         `json:"acr,omitempty"`
	Result        map[string]any `json:"result,omitempty"`
	Refusal       string         `json:"refusal,omitempty"`
}

// selectPublishAgent is publish's identity selection, the same rule as
// `cilock run`: an enrolled agent for this platform takes the agent path, a
// pending one is refused, and only with neither does the login path run. A
// store that cannot be read is refused, never read as "no agent".
func selectPublishAgent(platformURL string) (*auth.AgentCredential, error) {
	agent, err := auth.LookupAgent(platformURL)
	if err != nil {
		return nil, fmt.Errorf("read the enrolled agent store: %w", err)
	}
	if agent != nil {
		return agent, nil
	}
	pending, err := auth.LookupPendingAgent(platformURL)
	if err != nil {
		return nil, fmt.Errorf("read the enrolled agent store: %w", err)
	}
	if pending != nil {
		return nil, fmt.Errorf("the agent enrolled for %s is not active yet: run any `cilock run` to finish enrollment, then publish again", auth.NormalizeURL(platformURL))
	}
	return nil, nil
}

func runAgentPolicyPublish(cmd *cobra.Command, o policyPublishOpts, platformURL string, agent *auth.AgentCredential) error {
	out := cmd.OutOrStdout()
	ctx := cmdContext(cmd)
	if agent.RefreshCredential == "" {
		return fmt.Errorf("the agent enrolled for %s holds no refresh credential (a device-key or workload agent), and only a refresh credential can ask for a publish today; hand this step to your human", auth.NormalizeURL(platformURL))
	}
	source, datatype, err := readTypedPolicySource(cmd, o.file, o.datatype)
	if err != nil {
		return err
	}
	bearer, err := mintCeremonyBearer(ctx, platformURL, agent)
	if err != nil {
		return err
	}

	// 1. HYDRATE with the ceremony bearer, keeping the login path's three checks.
	_, _ = fmt.Fprintf(out, "Hydrating %s against %s as enrolled agent %s ...\n", o.file, platformURL, agent.AgentID)
	hyd, err := agentHydrate(cmd, platformURL, bearer, agent.TenantID, o.file, datatype, source, o.expectSHA256)
	if err != nil {
		return err
	}
	printDraftSummary(out, hyd.Summary)

	// 2. OPEN the ceremony with the hydrated bytes, and refuse unless the
	// platform names the agent's tenant and exactly those bytes.
	view, err := openPolicyReleaseCeremony(ctx, platformURL, bearer, datatype, hyd.HydratedSource, o)
	if err != nil {
		return err
	}
	approveURL, err := approvableCeremony(view, platformURL, agent.TenantID, datatype, hyd.HydratedSource)
	if err != nil {
		if view.ID != "" {
			_, _ = fmt.Fprintf(out, "\ndo not approve ceremony %s\n", view.ID)
		}
		return err
	}
	_, _ = fmt.Fprintf(out, "\nApproval needed: an owner or admin of the tenant opens this URL and signs with a passkey.\n  %s\n  ceremony: %s\n  policy:   sha256:%s\n  expires:  %s\n",
		approveURL, view.ID, view.SubjectSHA256, view.ExpiresAt.UTC().Format(time.RFC3339))
	for _, line := range view.Summary {
		_, _ = fmt.Fprintf(out, "  - %s\n", line)
	}
	_, _ = fmt.Fprintf(out, "\nWaiting for the signature ...\n")

	// 3. POLL until signed, refused or expired. Never re-open on its own: an
	// expired or refused ceremony needs a new command.
	done, err := pollCeremony(ctx, platformURL, agent, bearer, view.ID, view.ExpiresAt.Add(time.Minute))
	if err != nil {
		return err
	}
	res, err := signedRelease(done, view, agent.TenantID)
	if err != nil {
		return err
	}
	printPublishResult(out, res, platformURL)
	return nil
}

// approvableCeremony checks the opened ceremony against what this process
// hydrated and returns the approve URL to print, or why none may be.
func approvableCeremony(view *ceremonyView, platformURL, tenantID, payloadType, hydrated string) (string, error) {
	if err := checkOpenedCeremony(view, tenantID, payloadType, hydrated); err != nil {
		return "", err
	}
	return ceremonyApproveURL(platformURL, view.ApprovePath, view.ID)
}

// signedRelease is the release a finished ceremony reports. Success names a
// release over the bytes the human was shown, in the agent's tenant;
// anything less is not reported as published.
func signedRelease(done, opened *ceremonyView, tenantID string) (*policyPublishResult, error) {
	if done.Status != ceremonySigned {
		reason := done.Refusal
		if reason == "" {
			reason = done.Status
		}
		return nil, fmt.Errorf("ceremony %s ended %s (%s); nothing was published. Run publish again to ask again", done.ID, done.Status, reason)
	}
	res := ceremonyPublishResult(done)
	if res.ReleaseID == "" || done.TenantID != tenantID || !strings.EqualFold(res.PolicySHA256, opened.SubjectSHA256) || !strings.EqualFold(done.SubjectSHA256, opened.SubjectSHA256) {
		return nil, fmt.Errorf("ceremony %s reports signed, but its answer does not name a release over sha256:%s in tenant %s; check the release on the platform before relying on it", opened.ID, opened.SubjectSHA256, tenantID)
	}
	return res, nil
}

// agentHydrate is the login path's hydration and its checks, on the ceremony
// bearer and the agent's tenant.
func agentHydrate(cmd *cobra.Command, platformURL, bearer, tenantID, file, datatype, source, expectSHA256 string) (*policyHydrateResponse, error) {
	sess := &policySession{platformURL: platformURL, cred: &auth.Credential{Token: bearer, TenantID: tenantID}}
	hyd, err := hydratePolicySource(cmdContext(cmd), sess, datatype, source)
	if err != nil {
		return nil, err
	}
	if !hyd.Valid {
		return nil, refusedHydrationError(cmd.ErrOrStderr(), file, hyd)
	}
	if hyd.HydratedSource == "" {
		return nil, fmt.Errorf("platform reported %s valid but returned no hydrated policy", file)
	}
	for _, check := range []error{verifyHydratedDigest(hyd), verifySourceDigest(hyd, source), verifyResponseTenant(hyd, tenantID), checkExpectedHydration(hyd, expectSHA256)} {
		if check != nil {
			return nil, check
		}
	}
	return hyd, nil
}

// checkOpenedCeremony is the bind between what this process hydrated and what
// the human will be asked to sign.
func checkOpenedCeremony(view *ceremonyView, tenantID, payloadType, hydrated string) error {
	sum := sha256.Sum256([]byte(hydrated))
	want := hex.EncodeToString(sum[:])
	switch {
	case view.ID == "":
		return fmt.Errorf("the platform opened a ceremony but named no id")
	case view.Kind != agentCeremonyKind:
		return fmt.Errorf("the platform opened a %q ceremony, not %q", view.Kind, agentCeremonyKind)
	case view.PayloadType != payloadType:
		return fmt.Errorf("the platform opened the ceremony for payload type %q, not %q", view.PayloadType, payloadType)
	case view.TenantID != tenantID:
		return fmt.Errorf("the platform opened the ceremony in tenant %q, not the agent's tenant %q", view.TenantID, tenantID)
	case !strings.EqualFold(view.SubjectSHA256, want):
		return fmt.Errorf("the platform will ask for a signature over sha256:%s, not the hydrated policy sha256:%s", view.SubjectSHA256, want)
	}
	return nil
}

// ceremonyApproveURL joins the platform origin and the page path the
// platform returned. Only a plain absolute path is accepted, and only one
// whose last segment is the ceremony this process checked and polls: the URL
// is handed to a person, so it must stay on the platform's own origin and
// name the ceremony whose digest was printed beside it.
func ceremonyApproveURL(platformURL, approvePath, id string) (string, error) {
	if !strings.HasPrefix(approvePath, "/") || strings.HasPrefix(approvePath, "//") || strings.ContainsAny(approvePath, "\\?#@% \t\r\n") ||
		id == "" || !strings.HasSuffix(approvePath, "/"+id) {
		// Not echoed: a printed off-origin link is what this refuses.
		return "", fmt.Errorf("the platform returned an approve path that is not a plain path on its own origin (%d bytes)", len(approvePath))
	}
	return strings.TrimRight(platformURL, "/") + approvePath, nil
}

func ceremonyPublishResult(v *ceremonyView) *policyPublishResult {
	s := func(k string) string { x, _ := v.Result[k].(string); return x }
	return &policyPublishResult{
		DefinitionID: s("definition_id"), Definition: s("definition"), ReleaseID: s("release_id"), Tag: s("tag"),
		PolicyGitoid: s("policy_gitoid"), PolicySHA256: s("policy_sha256"), ACR: v.ACR, SignerEmail: v.SignerEmail,
	}
}

// mintCeremonyBearer asks the door for a ceremony-request bearer. No answer
// from the door ever touches the agent store: it is not redemption.
func mintCeremonyBearer(ctx context.Context, platformURL string, agent *auth.AgentCredential) (string, error) {
	// The refresh credential crosses the wire here, as at the exchange
	// (internal/auth/agentexchange.go), so the same transport rule applies.
	if err := config.RequireSecurePlatformURL(platformURL); err != nil {
		return "", err
	}
	body, _ := json.Marshal(map[string]string{
		"tenant_id": agent.TenantID, "agent_id": agent.AgentID, "refresh_credential": agent.RefreshCredential,
	})
	status, raw, err := ceremonyCall(ctx, http.MethodPost, platformURL, agentCeremonyTokenPath, "", body)
	if err != nil {
		return "", err
	}
	switch {
	case status == http.StatusNotFound:
		return "", fmt.Errorf("%s does not accept agent-requested publication yet; hand this step to your human, who runs the same command with --as-human in their own terminal", auth.NormalizeURL(platformURL))
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "", fmt.Errorf("%s refused the enrolled agent's credential (HTTP %d): re-enroll the agent with `cilock enroll agent --tenant <tenant-uuid>`, or have your human run the same command with --as-human", auth.NormalizeURL(platformURL), status)
	case status != http.StatusOK:
		return "", fmt.Errorf("the ceremony-token door on %s answered HTTP %d", auth.NormalizeURL(platformURL), status)
	}
	var tok struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil || tok.Token == "" {
		return "", fmt.Errorf("the ceremony-token door on %s returned no bearer", auth.NormalizeURL(platformURL))
	}
	return tok.Token, nil
}

func openPolicyReleaseCeremony(ctx context.Context, platformURL, bearer, payloadType, hydrated string, o policyPublishOpts) (*ceremonyView, error) {
	params := map[string]string{"definition": o.definition, "tag": o.tag}
	if o.description != "" {
		params["description"] = o.description
	}
	body, err := json.Marshal(map[string]any{
		"kind":    agentCeremonyKind,
		"subject": map[string]string{"payload_type": payloadType, "source": hydrated},
		"params":  params,
	})
	if err != nil {
		return nil, err
	}
	status, raw, err := ceremonyCall(ctx, http.MethodPost, platformURL, ceremoniesPath, bearer, body)
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, fmt.Errorf("the platform refused to open the ceremony (HTTP %d): %s", status, boundedCeremonyText(raw))
	}
	var view ceremonyView
	if err := json.Unmarshal(raw, &view); err != nil {
		return nil, fmt.Errorf("decode the opened ceremony: %w", err)
	}
	return &view, nil
}

// pollCeremony waits for a terminal status until deadline (the ceremony's
// own expiry plus a margin). A 401 re-mints the bearer once.
func pollCeremony(ctx context.Context, platformURL string, agent *auth.AgentCredential, bearer, id string, deadline time.Time) (*ceremonyView, error) {
	reminted := false
	for {
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("ceremony %s was still not signed after its expiry; its outcome is unconfirmed, so check the platform before publishing again", id)
		}
		view, err := getCeremony(ctx, platformURL, bearer, id)
		if errors.Is(err, errCeremonyBearerRejected) && !reminted {
			reminted = true
			if bearer, err = mintCeremonyBearer(ctx, platformURL, agent); err != nil {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		if view.ID != id {
			return nil, fmt.Errorf("the platform answered for ceremony %q, not %q", view.ID, id)
		}
		switch view.Status {
		case ceremonySigned, ceremonyRefused, ceremonyExpired:
			return view, nil
		case ceremonyPending, ceremonySigning:
		default:
			return nil, fmt.Errorf("ceremony %s has an unknown status %q", id, view.Status)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(agentCeremonyPollInterval):
		}
	}
}

func getCeremony(ctx context.Context, platformURL, bearer, id string) (*ceremonyView, error) {
	if id == "" || strings.ContainsAny(id, "/?#%") {
		return nil, fmt.Errorf("refusing to poll ceremony id %q", id)
	}
	status, raw, err := ceremonyCall(ctx, http.MethodGet, platformURL, ceremoniesPath+"/"+id, bearer, nil)
	if err != nil {
		return nil, err
	}
	if status == http.StatusUnauthorized {
		return nil, errCeremonyBearerRejected
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("read ceremony %s: HTTP %d: %s", id, status, boundedCeremonyText(raw))
	}
	var view ceremonyView
	if err := json.Unmarshal(raw, &view); err != nil {
		return nil, fmt.Errorf("decode ceremony %s: %w", id, err)
	}
	return &view, nil
}

// ceremonyCall carries the refresh credential (door) or the ceremony bearer,
// so it never follows a redirect off the platform's origin.
func ceremonyCall(ctx context.Context, method, platformURL, path, bearer string, body []byte) (int, []byte, error) {
	url := strings.TrimRight(platformURL, "/") + path
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return 0, nil, err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 60 * time.Second, CheckRedirect: config.SameOriginRedirect}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("call %s %s: %w", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, fmt.Errorf("read %s %s: %w", method, url, err)
	}
	return resp.StatusCode, raw, nil
}

func boundedCeremonyText(raw []byte) string {
	s := strings.TrimSpace(string(raw))
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
