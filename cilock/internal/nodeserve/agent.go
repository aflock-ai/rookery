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

package nodeserve

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/nodesigner"
)

// The node's agent principal. For dogfood a node holds ONE device-bound
// principal and every agent it launches signs as it (Cole, 2026-10-21; per-
// user custody is deferred, docs/architecture/alps2-contract.md). It is the
// ordinary agent store, kept in the node's own state directory, so it is
// enrolled with the ordinary command run as the node account:
//
//	CILOCK_STATE_DIR=<state-dir>/agent cilock enroll agent --device --device-key tpm --platform-url <url>

// AgentStateDir is the agent store directory inside the node's state dir.
func AgentStateDir(stateDir string) string { return filepath.Join(stateDir, "agent") }

// UseAgentStateDir points this process's agent store at the node's own,
// creating it 0700, unless CILOCK_STATE_DIR already names one.
func UseAgentStateDir(stateDir string) error {
	if _, set := os.LookupEnv("CILOCK_STATE_DIR"); set {
		return nil
	}
	dir := AgentStateDir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("agent store directory: %w", err)
	}
	return os.Setenv("CILOCK_STATE_DIR", dir)
}

// NodeAgentFor points the agent store at the node's state directory and
// loads the principal enrolled there.
func NodeAgentFor(stateDir, platformURL, tenantID string) (*NodeAgent, error) {
	if err := UseAgentStateDir(stateDir); err != nil {
		return nil, err
	}
	return LoadNodeAgent(platformURL, tenantID)
}

// NodeAgent is the node's one agent principal, held to the registration's
// tenant at every use: a credential replaced under the node by one from
// another tenant is refused when it is next exchanged, not only at start.
//
// Its pin moves only along a renewal this process performed (RenewIfDue,
// docs/design/planned/node-principal-renewal.md section 9); any other change
// of principal under the node is refused at its next exchange.
type NodeAgent struct {
	PlatformURL string
	TenantID    string // the node registration's

	// mu guards pin and prev. Exchange holds it for reading across its
	// exchange, so a renewal's promotion and pin move are one step to it.
	mu   sync.RWMutex
	pin  pinned  // what receipts name: the first exchange's answer, or the last renewal's
	prev *pinned // the one principal this process renewed from, admitted until it expires

	renewal *Renewal // nil: this node does not renew

	lookup   func(platformURL string) (*auth.AgentCredential, error)
	lookupID func(platformURL, agentID string) (*auth.AgentCredential, error)
	exchange func(platformURL string, cred auth.AgentCredential) (auth.AgentSigningIdentity, error)
	save     func(auth.AgentCredential) error
	redeem   func(platformURL string, expected auth.AgentCredential, spiffeID string) (auth.AgentSigningIdentity, error)
	now      func() time.Time

	// cache holds exchanged tokens in memory, per credential (tokencache.go).
	cache tokenCache
	// throttled reads a 429 out of an exchange error (auth.AgentExchangeThrottled);
	// wait waits out a short one. Both are seams for tests.
	throttled func(error) (time.Duration, bool)
	wait      func(context.Context, time.Duration) bool
}

// pinned is one principal the node signs as.
type pinned struct {
	spiffeID, agentID, trustDomain string
	expiresAt                      time.Time // recorded for a predecessor only
}

// enrollTenant is the --tenant the enrollment remedy names: the node
// registration's tenant, or the placeholder when the node knows none. cilock
// refuses an enrollment with no expected tenant (#25433).
func enrollTenant(tenantID string) string {
	if tenantID == "" {
		return "<tenant-uuid>"
	}
	return tenantID
}

// LoadNodeAgent finds the enrolled principal and exchanges it once, both to
// learn the SPIFFE ID receipts name and to refuse, before any launch, a node
// whose principal cannot sign.
func LoadNodeAgent(platformURL, tenantID string) (*NodeAgent, error) {
	a := &NodeAgent{PlatformURL: platformURL, TenantID: tenantID,
		lookup: auth.LookupAgent, lookupID: lookupActive, exchange: auth.ExchangeAgentCredential,
		save: auth.SavePendingAgent, redeem: auth.RedeemPendingAgentAs, now: time.Now,
		throttled: auth.AgentExchangeThrottled, wait: sleepCtx}
	if err := a.start(); err != nil {
		return nil, err
	}
	return a, nil
}

func lookupActive(platformURL, agentID string) (*auth.AgentCredential, error) {
	return auth.LookupAgentID(platformURL, agentID, false)
}

// start pins the store's active credential. Rule 4 of section 9 is what
// makes that safe: the active slot only ever holds a successor that already
// passed the expected-ID check.
func (a *NodeAgent) start() error {
	cred, id, _, err := a.identity(context.Background(), "")
	if err != nil {
		return err
	}
	a.pin = pinned{spiffeID: id.SPIFFEID, agentID: cred.AgentID, trustDomain: id.TrustDomain}
	return nil
}

// identity exchanges the current credential, refusing one from a tenant
// other than the registration's and, unless want is empty, one that answers
// for any principal but want. cached reports a token reused from memory.
//
// The store is read at every call, cache or not: an agent removed from the
// node, or replaced under it, loses its cached token here, before anything
// is signed with it.
func (a *NodeAgent) identity(ctx context.Context, want string) (*auth.AgentCredential, auth.AgentSigningIdentity, bool, error) {
	cred, err := a.lookup(a.PlatformURL)
	if err == nil && cred == nil {
		err = fmt.Errorf("no agent principal is enrolled for this node at %s: as the node account, run "+
			"CILOCK_STATE_DIR=%s cilock enroll agent --device --device-key tpm --tenant %s --platform-url %s", a.PlatformURL, os.Getenv("CILOCK_STATE_DIR"), enrollTenant(a.TenantID), a.PlatformURL)
	} else if err != nil {
		err = fmt.Errorf("the node's agent principal: %w", err)
	}
	if err != nil {
		if a.pin.agentID != "" {
			a.cache.forgetAgent(a.PlatformURL, a.TenantID, a.pin.agentID)
		}
		return nil, auth.AgentSigningIdentity{}, false, err
	}
	id, cached, err := a.exchangeAs(ctx, *cred, want)
	return cred, id, cached, err
}

// exchangeAs exchanges cred, held to the registration's tenant and, unless
// want is empty, to exactly the principal want names. A token cached for
// exactly this credential is reused while it has life left; concurrent
// callers share one exchange; a platform throttle holds every caller off the
// platform until its Retry-After, waiting out a short one once.
func (a *NodeAgent) exchangeAs(ctx context.Context, cred auth.AgentCredential, want string) (auth.AgentSigningIdentity, bool, error) {
	if cred.TenantID != a.TenantID {
		return auth.AgentSigningIdentity{}, false, fmt.Errorf("the node's agent principal is enrolled in tenant %s, but the node is registered in tenant %s; "+
			"the node signs only for its own tenant", cred.TenantID, a.TenantID)
	}
	if err := cred.CheckSigningEligibility(a.clock()); err != nil {
		a.cache.forgetAgent(a.PlatformURL, cred.TenantID, cred.AgentID)
		return auth.AgentSigningIdentity{}, false, err
	}
	key := keyFor(a.PlatformURL, cred)
	exchange := func() (auth.AgentSigningIdentity, error) { return a.exchange(a.PlatformURL, cred) }
	var (
		id     auth.AgentSigningIdentity
		cached bool
		err    error
	)
	for waited := false; ; waited = true {
		id, cached, err = a.cache.get(ctx, key, a.clock, exchange, a.throttleOf)
		var th *nodesigner.ThrottledError
		if waited || !errors.As(err, &th) || th.RetryAfter > maxThrottleWait || !a.waitFor(ctx, th.RetryAfter) {
			break
		}
	}
	if err != nil {
		if auth.IsAgentCredentialRejected(err) {
			a.cache.forgetAgent(a.PlatformURL, cred.TenantID, cred.AgentID)
		}
		return auth.AgentSigningIdentity{}, false, err
	}
	if want != "" && id.SPIFFEID != want {
		a.cache.forget(key)
		return auth.AgentSigningIdentity{}, false, fmt.Errorf("the node's agent principal is now %s, not the %s its receipts name", id.SPIFFEID, want)
	}
	return id, cached, nil
}

// Invalidate is nodesigner.Pipeline.Invalidate: it drops every cached token
// that answers for principal, so the next signing exchanges afresh.
func (a *NodeAgent) Invalidate(principal string) { a.cache.forgetPrincipal(principal) }

func (a *NodeAgent) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

func (a *NodeAgent) throttleOf(err error) (time.Duration, bool) {
	if a.throttled != nil {
		return a.throttled(err)
	}
	return auth.AgentExchangeThrottled(err)
}

func (a *NodeAgent) waitFor(ctx context.Context, d time.Duration) bool {
	if a.wait != nil {
		return a.wait(ctx, d)
	}
	return sleepCtx(ctx, d)
}

// Principal is Receipts.Principal: the one principal, for every agent user.
func (a *NodeAgent) Principal(string) (string, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.pin.spiffeID == "" {
		return "", errors.New("the node's agent principal has no SPIFFE ID")
	}
	return a.pin.spiffeID, nil
}

// Exchange is nodesigner.Pipeline.Exchange. It admits exactly the current
// pin and, until it expires, the one predecessor this process renewed from,
// so a launch begun before a renewal still signs as the principal its
// receipt names (section 9 rule 3). No third principal, ever.
func (a *NodeAgent) Exchange(ctx context.Context, principal string) (nodesigner.Identity, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var id auth.AgentSigningIdentity
	var cached bool
	var err error
	switch {
	case a.pin.spiffeID != "" && principal == a.pin.spiffeID:
		_, id, cached, err = a.identity(ctx, a.pin.spiffeID)
	case a.prev != nil && principal == a.prev.spiffeID:
		id, cached, err = a.predecessor(ctx)
	default:
		return nodesigner.Identity{}, fmt.Errorf("the launch names principal %s, not the node's %s", principal, a.pin.spiffeID)
	}
	if err != nil {
		return nodesigner.Identity{}, err
	}
	return nodesigner.Identity{Token: id.Token, SPIFFEID: id.SPIFFEID, UploadToken: id.UploadToken, Cached: cached}, nil
}

// predecessor exchanges the principal this process renewed from, read by
// its own agent id, until its recorded expiry.
func (a *NodeAgent) predecessor(ctx context.Context) (auth.AgentSigningIdentity, bool, error) {
	p := a.prev
	if !a.clock().Before(p.expiresAt) {
		a.cache.forgetAgent(a.PlatformURL, a.TenantID, p.agentID)
		return auth.AgentSigningIdentity{}, false, fmt.Errorf("the launch names %s, the node's previous principal, which expired at %s",
			p.spiffeID, p.expiresAt.Format(time.RFC3339))
	}
	cred, err := a.lookupID(a.PlatformURL, p.agentID)
	if err == nil && cred == nil {
		err = fmt.Errorf("the node's previous agent principal %s is no longer in the store", p.spiffeID)
	} else if err != nil {
		err = fmt.Errorf("the node's previous agent principal: %w", err)
	}
	if err != nil {
		a.cache.forgetAgent(a.PlatformURL, a.TenantID, p.agentID)
		return auth.AgentSigningIdentity{}, false, err
	}
	return a.exchangeAs(ctx, *cred, p.spiffeID)
}
