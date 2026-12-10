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

package cigate

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	maxAnswer     = 4 << 20
	fetchDeadline = 30 * time.Second
)

var (
	gitoidRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Source reads the gate of the repository a caller's workspace is the top of,
// from Pushgate's assignment and the platform's signed policy
// (docs/design/planned/cilockd-mcp-ci.md section 2, piece 5). The agent names
// nothing but a step: the repository comes from git in the workspace the
// owner-only socket carried, the assignment from Pushgate, the bytes from the
// platform's store, and the signature is checked here before any step is
// believed. It holds no state between calls.
type Source struct {
	// Platform is the installed platform origin; nothing a caller names is used.
	Platform string
	// Bearer is the enrolled agent's upload bearer, used to read the signed
	// policy from the platform's store. It reads; it never signs here.
	Bearer func(ctx context.Context) (string, error)
	// MCPBearer is the same agent's MCP access token for the hosted platform MCP.
	MCPBearer func(ctx context.Context) (string, error)
	// Hosted is the relay to the installed platform's MCP.
	Hosted *cilockd.Relay
	// TrustSource, when set, replaces the platform's discovery document as the
	// source of the CA and TSA a policy signature is checked against. It is a
	// seam for tests; the daemon leaves it nil.
	TrustSource func() (Trust, error)
	// HTTP is the client for platform and Pushgate reads. Nil means a client
	// with a deadline that follows no redirect off its origin.
	HTTP *http.Client
}

// policyAnswer is the part of the hosted pushgate_repo_policy answer the gate
// is built from (judge-api/pkg/agentflow/tools/pushgate/repopolicy.go,
// RepoPolicyOutput). Pushgate's assignment is the platform's, and the hosted
// tool is the one door an enrolled agent's token may use to read it: the
// agent's upload bearer is confined to its agent routes, and the requirements
// and repository-catalog routes refuse it (403, measured on agent-dfw1).
type policyAnswer struct {
	State    string `json:"state"`
	Policies []struct {
		Name         string `json:"name"`
		Mode         string `json:"mode"`
		DefinitionID string `json:"definition_id"`
		ReleaseID    string `json:"release_id"`
		PolicyGitoid string `json:"policy_gitoid"`
		PolicyDigest string `json:"policy_digest"`
		Availability string `json:"availability"`
	} `json:"policies"`
}

func (s *Source) client() *http.Client {
	if s.HTTP != nil {
		return s.HTTP
	}
	return &http.Client{Timeout: fetchDeadline, CheckRedirect: config.SameOriginRedirect}
}

func gateErr(code, why string) error { return &cilockd.CIError{Code: code, Why: why} }

// Gate implements cilockd.GateSource. A failure that is not a *cilockd.CIError
// is "could not read", which the caller turns into a refusal and never into
// "no gate".
func (s *Source) Gate(ctx context.Context, _ mcptools.Caller) (cilockd.CIGate, error) {
	dir, ok := cilockd.WorkspaceFrom(ctx)
	if !ok {
		return cilockd.CIGate{}, gateErr(cilockd.CodeCIWorkspace, "this connection names no workspace; start the MCP server with `cilock mcp` from the repository")
	}
	w, err := cilockd.ReadCIWorkspace(ctx, dir)
	if err != nil {
		return cilockd.CIGate{}, gateErr(cilockd.CodeCIWorkspace, "the workspace is not a GitHub checkout cilockd can read: "+err.Error())
	}
	if w.Ref == "" {
		return cilockd.CIGate{}, gateErr(cilockd.CodeCIWorkspace, "the checkout is on a detached HEAD; check out a branch so the gate for it can be read")
	}
	clean := cilockd.VerifyCICheckout(ctx, w.Top, w.Commit) == nil
	ans, err := s.assignment(ctx, w)
	if err != nil {
		return cilockd.CIGate{}, err
	}
	rels, err := gateReleases(ans)
	if err != nil {
		return cilockd.CIGate{}, err
	}
	tok, err := s.Bearer(ctx)
	if err != nil {
		return cilockd.CIGate{}, fmt.Errorf("agent bearer: %w", err)
	}
	trust, err := s.trustFor()
	if err != nil {
		return cilockd.CIGate{}, err
	}
	var steps []cilockd.CIStep
	for _, rel := range rels {
		raw, err := s.get(ctx, tok, s.Platform+"/archivista/download/"+rel.PolicyGitoid, s.Platform)
		if err != nil {
			return cilockd.CIGate{}, err
		}
		pol, err := VerifyPolicy(raw, rel.PolicyDigest, trust)
		if err != nil {
			return cilockd.CIGate{}, gateErr(cilockd.CodeCIPolicyUnverified, err.Error())
		}
		for _, st := range ResolveSteps(ctx, pol) {
			st.Release = cilockd.CIRelease{Gitoid: rel.PolicyGitoid, Digest: rel.PolicyDigest, DefinitionID: rel.DefinitionID, ReleaseID: rel.ReleaseID}
			st.Display = rel.Name
			steps = append(steps, st)
		}
	}
	first := cilockd.CIRelease{Gitoid: rels[0].PolicyGitoid, Digest: rels[0].PolicyDigest, DefinitionID: rels[0].DefinitionID, ReleaseID: rels[0].ReleaseID}
	return cilockd.CIGate{Repo: w.Repo, Commit: w.Commit, Workdir: w.Top, Clean: clean, Release: first, Steps: nameSteps(steps)}, nil
}

// nameSteps keeps a step's own name when it is unique across the gate's
// releases. A name two releases share is prefixed with the release name; one
// that still collides (two releases of one name, as a definition's versions
// are) gets the release id too; and one that still collides after that, which
// needs a step literally named like a generated name, is not runnable. Every
// ci_steps entry therefore names exactly one step.
func nameSteps(steps []cilockd.CIStep) []cilockd.CIStep {
	count := func() map[string]int {
		m := map[string]int{}
		for _, s := range steps {
			m[s.Name]++
		}
		return m
	}
	for _, qualify := range []func(cilockd.CIStep) string{
		func(s cilockd.CIStep) string { return s.Display + ":" + s.Name },
		func(s cilockd.CIStep) string { return s.Display + "@" + short(s.Release.ReleaseID) + ":" + s.Name },
	} {
		seen := count()
		for i := range steps {
			if seen[steps[i].Name] > 1 {
				steps[i].Name = qualify(steps[i])
			}
		}
	}
	seen := count()
	for i := range steps {
		if seen[steps[i].Name] > 1 && steps[i].NotRunnable == nil {
			steps[i].NotRunnable = &cilockd.CIReason{Code: ReasonDuplicateName, Why: "two steps of the gate have this name, so it cannot be told which one a request means"}
			steps[i].Argv, steps[i].Attestors = nil, nil
		}
	}
	return steps
}

func short(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

type release struct{ Name, DefinitionID, ReleaseID, PolicyGitoid, PolicyDigest string }

// gateReleases are the releases whose steps the gate is: every assigned
// release Pushgate enforces (mode block). A release in warn mode judges
// nothing, so cilockd does not offer its steps. Two states are verified
// answers: Pushgate not guarding the repository, and no blocking custom
// release; anything else that is not an available answer is "could not read".
func gateReleases(r policyAnswer) ([]release, error) {
	switch {
	case r.State == "disconnected":
		return nil, gateErr(cilockd.CodeCINoGate, "Pushgate does not guard this repository; a person connects it at the Pushgate settings page")
	case r.State != "available":
		return nil, errors.New("pushgate answered " + r.State)
	}
	var out []release
	for _, p := range r.Policies {
		if p.Mode != "block" {
			continue
		}
		if p.Availability != "supported" || !gitoidRe.MatchString(p.PolicyGitoid) || p.PolicyDigest == "" {
			return nil, gateErr(cilockd.CodeCIPolicyUnverified, "an assigned release is not one Pushgate can enforce")
		}
		out = append(out, release{p.Name, p.DefinitionID, p.ReleaseID, p.PolicyGitoid, p.PolicyDigest})
	}
	if len(out) == 0 {
		return nil, gateErr(cilockd.CodeCINoGate, "no custom policy release is enforced on this repository, so there is no gate to run here")
	}
	return out, nil
}

// assignment asks the hosted Pushgate tool which policy release is assigned to
// the repository at this commit and branch, with the agent's own MCP token.
func (s *Source) assignment(ctx context.Context, w cilockd.CIWorkspace) (policyAnswer, error) {
	tok, err := s.MCPBearer(ctx)
	if err != nil {
		return policyAnswer{}, fmt.Errorf("agent mcp token: %w", err)
	}
	args, _ := json.Marshal(map[string]string{"repo": w.Repo, "commit": w.Commit, "ref": w.Ref})
	res, err := s.Hosted.Call(ctx, tok, "pushgate_repo_policy", args)
	if err != nil {
		return policyAnswer{}, fmt.Errorf("hosted pushgate_repo_policy: %w", err)
	}
	if res == nil || res.IsError {
		return policyAnswer{}, errors.New("hosted pushgate_repo_policy refused: " + resultText(res))
	}
	var raw []byte
	if res.StructuredContent != nil {
		if raw, err = json.Marshal(res.StructuredContent); err != nil {
			return policyAnswer{}, err
		}
	} else {
		raw = []byte(resultText(res))
	}
	var a policyAnswer
	if err := json.Unmarshal(raw, &a); err != nil {
		return policyAnswer{}, errors.New("the policy answer did not decode")
	}
	return a, nil
}

// get reads one URL on origin with the bearer: https only, no redirect, a
// bounded body. A non-200 is "could not read".
func (s *Source) get(ctx context.Context, tok, rawURL, origin string) ([]byte, error) {
	if !config.SameOrigin(rawURL, origin) {
		return nil, errors.New("a read left its origin")
	}
	if err := config.RequireSecurePlatformURL(rawURL); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, fetchDeadline)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	c := *s.client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return nil, errors.New("a platform read failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("a platform read answered %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil || len(b) > maxAnswer {
		return nil, errors.New("a platform answer was unreadable or too large")
	}
	return b, nil
}

func (s *Source) trustFor() (Trust, error) {
	if s.TrustSource != nil {
		return s.TrustSource()
	}
	return s.trust()
}

// trust is the platform's CA and TSA from its discovery document, bound to the
// pinned bundle the way `cilock verify` binds them.
func (s *Source) trust() (Trust, error) {
	d, err := config.Discover(s.Platform)
	if err != nil || d.Signing == nil || strings.TrimSpace(d.Signing.TrustBundlePEM) == "" {
		return Trust{}, errors.New("the platform publishes no signing trust bundle")
	}
	certs, err := parseCerts([]byte(d.Signing.TrustBundlePEM))
	if err != nil {
		return Trust{}, err
	}
	var tr Trust
	tr.Roots, tr.Intermediates = rootsAndIntermediates(certs)
	tsaPEM, err := config.FetchTSACertChain(s.Platform, d, []byte(d.Signing.TrustBundlePEM))
	if err != nil || len(tsaPEM) == 0 {
		return Trust{}, errors.New("the platform's timestamp chain could not be read")
	}
	tsa, err := parseCerts(tsaPEM)
	if err != nil {
		return Trust{}, err
	}
	tr.Timestampers = []timestamp.TimestampVerifier{timestamp.NewVerifier(timestamp.VerifyWithCerts(tsa))}
	return tr, nil
}

// rootsAndIntermediates splits a trust bundle: a root is a CA whose issuer is its subject and whose own key verifies
// its signature; everything else is an intermediate. Matching names alone would make a CA rollover certificate,
// signed by the previous key, an independent root.
func rootsAndIntermediates(certs []*x509.Certificate) (roots, intermediates []*x509.Certificate) {
	for _, c := range certs {
		if c.IsCA && bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil {
			roots = append(roots, c)
		} else {
			intermediates = append(intermediates, c)
		}
	}
	return roots, intermediates
}

func parseCerts(p []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, p = pem.Decode(p)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, errors.New("a trust bundle holds a block that is not a certificate")
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, errors.New("a trust certificate does not parse")
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("a trust bundle holds no certificate")
	}
	return out, nil
}

// resultText is the first text of a tool result, for the operator's log.
func resultText(res *mcp.CallToolResult) string {
	if res != nil {
		for _, c := range res.Content {
			if t, ok := c.(*mcp.TextContent); ok {
				return t.Text
			}
		}
	}
	return "no text"
}
