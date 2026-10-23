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
}

// pinned is one principal the node signs as.
type pinned struct {
	spiffeID, agentID, trustDomain string
	expiresAt                      time.Time // recorded for a predecessor only
}

// LoadNodeAgent finds the enrolled principal and exchanges it once, both to
// learn the SPIFFE ID receipts name and to refuse, before any launch, a node
// whose principal cannot sign.
func LoadNodeAgent(platformURL, tenantID string) (*NodeAgent, error) {
	a := &NodeAgent{PlatformURL: platformURL, TenantID: tenantID,
		lookup: auth.LookupAgent, lookupID: lookupActive, exchange: auth.ExchangeAgentCredential,
		save: auth.SavePendingAgent, redeem: auth.RedeemPendingAgentAs, now: time.Now}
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
	cred, id, err := a.identity("")
	if err != nil {
		return err
	}
	a.pin = pinned{spiffeID: id.SPIFFEID, agentID: cred.AgentID, trustDomain: id.TrustDomain}
	return nil
}

// identity exchanges the current credential, refusing one from a tenant
// other than the registration's and, unless want is empty, one that answers
// for any principal but want.
func (a *NodeAgent) identity(want string) (*auth.AgentCredential, auth.AgentSigningIdentity, error) {
	cred, err := a.lookup(a.PlatformURL)
	if err != nil {
		return nil, auth.AgentSigningIdentity{}, fmt.Errorf("the node's agent principal: %w", err)
	}
	if cred == nil {
		return nil, auth.AgentSigningIdentity{}, fmt.Errorf("no agent principal is enrolled for this node at %s: as the node account, run "+
			"CILOCK_STATE_DIR=%s cilock enroll agent --device --device-key tpm --platform-url %s", a.PlatformURL, os.Getenv("CILOCK_STATE_DIR"), a.PlatformURL)
	}
	id, err := a.exchangeAs(*cred, want)
	return cred, id, err
}

// exchangeAs exchanges cred, held to the registration's tenant and, unless
// want is empty, to exactly the principal want names.
func (a *NodeAgent) exchangeAs(cred auth.AgentCredential, want string) (auth.AgentSigningIdentity, error) {
	if cred.TenantID != a.TenantID {
		return auth.AgentSigningIdentity{}, fmt.Errorf("the node's agent principal is enrolled in tenant %s, but the node is registered in tenant %s; "+
			"the node signs only for its own tenant", cred.TenantID, a.TenantID)
	}
	id, err := a.exchange(a.PlatformURL, cred)
	if err != nil {
		return auth.AgentSigningIdentity{}, err
	}
	if want != "" && id.SPIFFEID != want {
		return auth.AgentSigningIdentity{}, fmt.Errorf("the node's agent principal is now %s, not the %s its receipts name", id.SPIFFEID, want)
	}
	return id, nil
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
func (a *NodeAgent) Exchange(_ context.Context, principal string) (nodesigner.Identity, error) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var id auth.AgentSigningIdentity
	var err error
	switch {
	case a.pin.spiffeID != "" && principal == a.pin.spiffeID:
		_, id, err = a.identity(a.pin.spiffeID)
	case a.prev != nil && principal == a.prev.spiffeID:
		id, err = a.predecessor()
	default:
		return nodesigner.Identity{}, fmt.Errorf("the launch names principal %s, not the node's %s", principal, a.pin.spiffeID)
	}
	if err != nil {
		return nodesigner.Identity{}, err
	}
	return nodesigner.Identity{Token: id.Token, SPIFFEID: id.SPIFFEID, UploadToken: id.UploadToken}, nil
}

// predecessor exchanges the principal this process renewed from, read by
// its own agent id, until its recorded expiry.
func (a *NodeAgent) predecessor() (auth.AgentSigningIdentity, error) {
	p := a.prev
	if !a.now().Before(p.expiresAt) {
		return auth.AgentSigningIdentity{}, fmt.Errorf("the launch names %s, the node's previous principal, which expired at %s",
			p.spiffeID, p.expiresAt.Format(time.RFC3339))
	}
	cred, err := a.lookupID(a.PlatformURL, p.agentID)
	if err != nil {
		return auth.AgentSigningIdentity{}, fmt.Errorf("the node's previous agent principal: %w", err)
	}
	if cred == nil {
		return auth.AgentSigningIdentity{}, fmt.Errorf("the node's previous agent principal %s is no longer in the store", p.spiffeID)
	}
	return a.exchangeAs(*cred, p.spiffeID)
}
