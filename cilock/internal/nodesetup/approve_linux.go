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

//go:build linux

package nodesetup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/nodeapprove"
	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
)

// SetupStateDir is root's own directory, outside the node account's: the
// open approval request waits here between runs of setup.
const SetupStateDir = nodeinstall.SetupStateDir

// EK is this TPM's endorsement key: its DER SubjectPublicKeyInfo, its
// nodeevidence key type and, when the TPM holds one, the manufacturer's
// certificate for it.
type EK struct {
	PublicDER, CertDER []byte
	KeyType            string
}

// Approver waits for a human to approve the EK: nodeapprove.Client.Wait.
type Approver func(ctx context.Context, dir string, ev nodeapprove.Evidence, prompt func(nodeapprove.Pending)) (*nodeapprove.Approval, error)

// Activator redeems a pending agent principal: auth.ActivateEnrolledAgent.
type Activator func(platformURL string, expected auth.AgentCredential) (auth.AgentSigningIdentity, error)

// principalTTL is the lifetime setup asks for: the platform's default for an
// agent principal. A node renews it by node-key proof, never by a longer one
// (docs/architecture/pushgate-agent-policy-contract.md, amended 2026-10-22).
const principalTTL = 8 * time.Hour

// approve is step 4: print what the approver compares, open (or resume) the
// device-flow request, show only its code and page, and wait. The wait ends
// at the code's lifetime; Ctrl-C leaves the request for the next run.
func approve(ctx context.Context, env Env, d Defaults) (*nodeapprove.Approval, error) {
	w, h := env.Out, env.Host
	ek, err := env.ReadEK()
	if err != nil {
		return nil, fmt.Errorf("reading this TPM's endorsement key: %w", err)
	}
	sum := sha256.Sum256(ek.PublicDER)
	fp := hex.EncodeToString(sum[:])
	if ek.KeyType != "" {
		say(w, "  EK type     %s (--ek-type)\n", ek.KeyType)
	}
	say(w, "  EK sha256   %s\n", groupHex(fp))
	say(w, "  Compare     first %s, last %s, with the approval page\n", fp[:8], fp[len(fp)-8:])
	ev := nodeapprove.Evidence{
		TenantID: d.Tenant.Value, EKPublicDER: ek.PublicDER, EKCertDER: ek.CertDER,
		Host: hostName(h), OS: osName(h), AWSInstanceID: d.AWSInstanceID,
	}
	ev.Agent = nodeapprove.AgentRequest{Name: "node " + ev.Host, TTLSeconds: int64(principalTTL / time.Second)}
	a, err := env.Approve(ctx, filepath.Join(h.Root, SetupStateDir), ev, func(p nodeapprove.Pending) {
		say(w, "  Code        %s\n", p.UserCode)
		say(w, "  Open        %s and type the code\n", p.VerificationURI)
		say(w, "  Expires     %s (in about %s)\n", p.ExpiresAt.UTC().Format("15:04 MST"), time.Until(p.ExpiresAt).Round(time.Minute))
		say(w, "  Waiting...  Ctrl-C is safe: run this again to keep waiting on the same code\n")
	})
	switch {
	case err == nil:
		say(w, "  ok   approved in %s (approval %s)\n", approvedIn(a), a.ApprovalID)
		return a, nil
	case errors.Is(err, nodeapprove.ErrDenied):
		return nil, fmt.Errorf("%w. Nothing was registered; ask the approver why, then run cilock node setup again", err)
	case errors.Is(err, nodeapprove.ErrExpired):
		return nil, err
	case errors.Is(err, nodeapprove.ErrEKAlreadyApproved):
		// No usable node.json, yet the EK is approved: the node's state was
		// lost or purged. Another approval could never commit.
		return nil, fmt.Errorf("this TPM's EK is already approved for tenant %s, so no code was issued; revoke that approval, or restore the node's state, then run cilock node setup again", tenantLabel(d))
	case ctx.Err() != nil:
		return nil, errors.New("stopped while waiting for approval; run cilock node setup again to keep waiting on the same code")
	default:
		return nil, fmt.Errorf("waiting for approval: %w", err)
	}
}

func approvedIn(a *nodeapprove.Approval) string {
	if a.TenantName == "" {
		return a.TenantID
	}
	return a.TenantName + " (" + a.TenantID + ")"
}

// hostName is the claim shown under "the machine says": the kernel's name,
// cut to the [a-z0-9.-]{1,64} the request allows.
func hostName(h nodeinstall.Host) string {
	b, _ := os.ReadFile(filepath.Join(h.Root, "/proc/sys/kernel/hostname")) // #nosec G304 -- fixed procfs path under the host root
	var out strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(string(b))) {
		if out.Len() == 64 {
			break
		}
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			out.WriteRune(r)
		}
	}
	if out.Len() == 0 {
		return "unnamed"
	}
	return out.String()
}

// osName is os-release's PRETTY_NAME, at most 64 bytes, never a cut rune.
func osName(h nodeinstall.Host) string {
	f, err := os.Open(filepath.Join(h.Root, "/etc/os-release")) // #nosec G304 -- fixed path under the host root
	if err != nil {
		return "Linux"
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for s.Scan() {
		v, ok := bytes.CutPrefix(s.Bytes(), []byte("PRETTY_NAME="))
		if !ok {
			continue
		}
		name := string(v)
		if u, err := strconv.Unquote(name); err == nil {
			name = u
		}
		for len(name) > 64 || !utf8.ValidString(name) {
			name = name[:len(name)-1]
		}
		if name != "" {
			return name
		}
	}
	// A read error ends the scan early. This display claim cannot fail the
	// approval, so it falls back to "Linux", as for a missing os-release.
	_ = s.Err()
	return "Linux"
}

// principal keeps the agent principal the approval delivered, in root's own
// store under SetupStateDir: pending first, then redeemed, since only the
// platform's first exchange activates it (within ten minutes). A rerun that
// finds it active goes on; one that finds it pending redeems it again. A
// resumed run that finds neither cannot get it back (the seal key died with
// the run that asked), so the request is dropped and the next run starts a
// new ceremony, as the contract says.
func principal(env Env, d Defaults, a *nodeapprove.Approval) error {
	w, platform := env.Out, d.Platform.Value
	dir := filepath.Join(env.Host.Root, SetupStateDir)
	if err := useSetupAgentStore(dir); err != nil {
		return err
	}
	if a.Credential != "" {
		exp, err := parseExpiry(a.ExpiresAt)
		if err != nil {
			return fmt.Errorf("the approval's agent principal has an unreadable expires_at: %w", err)
		}
		if err := auth.SavePendingAgent(auth.AgentCredential{
			PlatformURL: platform, TenantID: a.TenantID, AgentID: a.AgentID, RefreshCredential: a.Credential, ExpiresAt: exp,
		}); err != nil {
			return fmt.Errorf("storing the node's agent principal: %w", err)
		}
	}
	if c, err := activePrincipal(platform, a); err != nil || c != nil {
		if c != nil {
			say(w, "  ok   agent principal %s (%s)\n", c.AgentID, until(c.ExpiresAt))
		}
		return err
	}
	// Root's copy has lapsed. A node whose own store holds this approval's
	// principal finished setup earlier, yet the verified-state check before
	// step 4 found no live registration for it (#15242): refused, not guessed.
	if held, err := holds(filepath.Join(env.Host.Root, NodeStateDir, "agent", agentStoreFile), a); err != nil {
		return err
	} else if held {
		return alreadySetUp(a)
	}
	pending, err := auth.LookupAgentID(platform, a.AgentID, true)
	if err != nil {
		return err
	}
	if a.AgentID == "" || pending == nil {
		// The next ceremony starts with an empty store, so the hand-off finds
		// exactly the principal it redeems.
		return errors.Join(errors.New("this TPM is approved, but its agent principal went to an earlier run of setup and cannot be opened here; run cilock node setup again for a new code"),
			nodeapprove.Clear(dir), os.RemoveAll(filepath.Join(dir, "agent")))
	}
	if _, err := env.Activate(platform, auth.AgentCredential{TenantID: a.TenantID, AgentID: a.AgentID}); err != nil {
		return fmt.Errorf("activating the node's agent principal: %w", err)
	}
	say(w, "  ok   agent principal %s active (%s)\n", a.AgentID, until(pending.ExpiresAt))
	return nil
}

// activePrincipal is the unexpired principal setup already redeemed for this
// approval. A resumed poll may not name the agent; setup's store holds only
// the node's principal, so the newest one for this tenant is it.
func activePrincipal(platform string, a *nodeapprove.Approval) (*auth.AgentCredential, error) {
	var c *auth.AgentCredential
	var err error
	if a.AgentID != "" {
		c, err = auth.LookupAgentID(platform, a.AgentID, false)
	} else {
		c, err = auth.LookupAgent(platform)
	}
	if err != nil || c == nil || c.TenantID != a.TenantID {
		return nil, err
	}
	if c.ExpiresAt.IsZero() || !time.Now().Before(c.ExpiresAt) {
		return nil, nil
	}
	return c, nil
}

// useSetupAgentStore points this process's agent store at root's own,
// whatever CILOCK_STATE_DIR said: the principal is the node's, not the
// operator's.
func useSetupAgentStore(dir string) error {
	store := filepath.Join(dir, "agent")
	if err := os.MkdirAll(store, 0o700); err != nil {
		return fmt.Errorf("making %s: %w", store, err)
	}
	return os.Setenv("CILOCK_STATE_DIR", store)
}

// parseExpiry reads the principal's expires_at strictly: absent, or a value
// that does not parse, is an error, never "unbounded".
func parseExpiry(raw string) (time.Time, error) {
	if raw == "" {
		return time.Time{}, errors.New("it is absent")
	}
	return time.Parse(time.RFC3339, raw)
}

func until(t time.Time) string {
	if t.IsZero() {
		return "expiry not stated"
	}
	return "until " + t.UTC().Format(time.RFC3339)
}
