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
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// mintSkew is how long before its exp a cached token is replaced, so a token
// is never handed out with seconds left.
const mintSkew = 30 * time.Second

// enrolledMinter is cilockd's TokenSource: the MCP token of the agent this
// uid enrolled, from the same exchange as `cilock agent bearer --resource
// <platform>/mcp` (mcpBearerForAgent). It reads the daemon's own uid's agent
// store, which is why it is wired only on the owner-only socket, where the
// daemon and the one caller it serves are the same uid
// (docs/design/planned/cilockd-mcp-token.md D1, D2).
type enrolledMinter struct {
	platform string
	resource string
	resolve  func(platformURL string) (*auth.AgentCredential, error)
	exchange func(ctx context.Context, platformURL, resource string, cred *auth.AgentCredential) (string, error)
	now      func() time.Time

	// sem is held for the cache read and any exchange; it is a channel so a
	// caller whose request is cancelled stops waiting for another caller's
	// exchange instead of queueing behind it, and the holder's own context
	// reaches its exchange's request (#25738).
	sem    chan struct{}
	cached string
	key    string
	exp    time.Time
}

func newEnrolledMinter(platform, resource string) *enrolledMinter {
	return &enrolledMinter{platform: platform, resource: resource, resolve: auth.ResolveAgentCredential,
		exchange: mcpBearerForAgent, now: time.Now, sem: make(chan struct{}, 1)}
}

// notEnrolledInstruction is what an agent with no enrollment is told. Both
// commands exist in this binary: `enroll agent` approves on one page with the
// person's passkey; `pushgate init` computes the whole bundle (its one-page
// approval is not served yet, judge #25285, so it prints the plan).
func (m *enrolledMinter) notEnrolledInstruction() error {
	return &cilockd.NotEnrolled{Instruction: fmt.Sprintf("%s for %s on this machine, so no hosted Pushgate tool can be listed. Run `cilock enroll agent --tenant <tenant-uuid> --platform-url %s --repo <owner/name>` in the repository (it opens one approval page for the person to approve with their passkey), then call this again; `cilock pushgate init --repo <owner/name> --plan` prints everything the repository needs",
		cilockd.ErrNotEnrolled, auth.NormalizeURL(m.platform), auth.NormalizeURL(m.platform))}
}

// MCPToken returns the enrolled agent's MCP token, exchanged for the
// installed platform's /mcp resource only. A token is reused until shortly
// before its exp, and never across a change of enrolled credential.
func (m *enrolledMinter) MCPToken(ctx context.Context) (string, error) {
	cred, err := m.resolve(m.platform)
	if err != nil {
		return "", fmt.Errorf("the enrolled agent for %s cannot be read: %w", auth.NormalizeURL(m.platform), err)
	}
	if cred == nil {
		return "", m.notEnrolledInstruction()
	}
	key := strings.Join([]string{cred.TenantID, cred.AgentID, cred.EnrolledAt.UTC().Format(time.RFC3339Nano), cred.ExpiresAt.UTC().Format(time.RFC3339Nano)}, "|")
	select {
	case m.sem <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	defer func() { <-m.sem }()
	// A request that was cancelled while it waited for the lock must not start
	// another exchange after an earlier one failed.
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if m.cached != "" && m.key == key && m.now().Add(mintSkew).Before(m.exp) {
		return m.cached, nil
	}
	tok, err := m.exchange(ctx, m.platform, m.resource, cred)
	if err != nil {
		return "", err
	}
	m.cached, m.key, m.exp = "", key, tokenExpiry(tok)
	if !m.exp.IsZero() {
		m.cached = tok
	}
	return tok, nil
}

// tokenExpiry is the token's exp claim, read without verifying anything (the
// hosted MCP verifies); zero when it names none, so such a token is not cached.
func tokenExpiry(tok string) time.Time {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var c struct {
		Exp float64 `json:"exp"`
	}
	if json.Unmarshal(raw, &c) != nil || c.Exp <= 0 {
		return time.Time{}
	}
	return time.Unix(int64(c.Exp), 0)
}

// withOwnerMint lets cfg's relay mint the enrolled agent's token for a caller
// on the owner-only socket, and for no other: it is called by the owner-socket
// serve path and by nothing that serves TCP. uid is the daemon's own.
func withOwnerMint(cfg *cilockd.Config, uid int) {
	if cfg.Hosted == nil {
		return
	}
	cfg.Hosted.Mint = newEnrolledMinter(cfg.PlatformURL, cfg.Hosted.Endpoint)
	cfg.Hosted.MintUID = strconv.Itoa(uid)
}
