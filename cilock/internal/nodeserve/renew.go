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
	"crypto"
	"errors"
	"fmt"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/noderenew"
)

// Renewal is what a node needs to renew its own principal: the platform's
// renewal client, the node's registered key and its registration id
// (docs/design/planned/node-principal-renewal.md, section 2).
type Renewal struct {
	Renewer interface {
		Renew(ctx context.Context, node crypto.Signer, tenant, reg, agentID string) (*noderenew.Renewed, error)
	}
	NodeKey        crypto.Signer
	RegistrationID string
}

// ErrRenewalUnavailable is RenewIfDue on a node set up without renewal.
var ErrRenewalUnavailable = errors.New("this node has no renewal configured")

// EnableRenewal lets RenewIfDue renew the node's principal through r.
func (a *NodeAgent) EnableRenewal(r Renewal) { a.renewal = &r }

// RenewIfDue renews the pinned principal once less than a third of its
// lifetime remains, or after it expired (section 9 rule 1), and reports
// whether the pin moved. The successor is checked for exactly the SPIFFE ID
// this renewal expects before the store promotes it (rule 2); any failure
// leaves the predecessor active, pinned and signing. Callers run it from one
// goroutine; the schedule of retries is theirs.
func (a *NodeAgent) RenewIfDue(ctx context.Context) (bool, error) {
	if a.renewal == nil {
		return false, ErrRenewalUnavailable
	}
	a.mu.RLock()
	cur := a.pin
	a.mu.RUnlock()

	cred, err := a.lookupID(a.PlatformURL, cur.agentID)
	if err != nil {
		return false, fmt.Errorf("the node's agent principal: %w", err)
	}
	if cred == nil {
		return false, fmt.Errorf("the node's agent principal %s is no longer in the store", cur.spiffeID)
	}
	due, err := renewalDue(*cred, a.now())
	if err != nil || !due {
		return false, err
	}

	renewed, err := a.renewal.Renewer.Renew(ctx, a.renewal.NodeKey, a.TenantID, a.renewal.RegistrationID, cur.agentID)
	if err != nil {
		return false, fmt.Errorf("renewing the node's principal %s: %w", cur.spiffeID, err)
	}
	if renewed.AgentID == "" || renewed.AgentID == cur.agentID {
		return false, fmt.Errorf("the renewal of %s answered principal %q, not a successor; nothing was stored", cur.spiffeID, renewed.AgentID)
	}
	enrolled := a.now().UTC()
	if !enrolled.After(cred.EnrolledAt) { // the store's newest active credential is the pin
		enrolled = cred.EnrolledAt.Add(time.Second)
	}
	successor := auth.AgentCredential{
		EnrolledAt: enrolled, PlatformURL: a.PlatformURL, TenantID: renewed.TenantID, AgentID: renewed.AgentID,
		RefreshCredential: renewed.Credential, TrustDomain: cur.trustDomain, ExpiresAt: renewed.ExpiresAt,
	}
	if err := a.save(successor); err != nil {
		return false, fmt.Errorf("storing the node's renewed principal: %w", err)
	}
	want := "spiffe://" + cur.trustDomain + "/tenant/" + a.TenantID + "/agent/" + renewed.AgentID

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pin != cur {
		return false, fmt.Errorf("the node's principal moved to %s during the renewal of %s", a.pin.spiffeID, cur.spiffeID)
	}
	id, err := a.redeem(a.PlatformURL, successor, want)
	if err != nil {
		return false, fmt.Errorf("activating the node's renewed principal: %w", err)
	}
	prev := cur
	prev.expiresAt = cred.ExpiresAt
	a.prev = &prev
	a.pin = pinned{spiffeID: id.SPIFFEID, agentID: renewed.AgentID, trustDomain: id.TrustDomain}
	return true, nil
}

// renewalDue reports whether less than a third of c's lifetime remains. A
// credential that does not record both ends of its lifetime cannot be
// timed, and is not renewed blindly.
func renewalDue(c auth.AgentCredential, now time.Time) (bool, error) {
	lifetime := c.ExpiresAt.Sub(c.EnrolledAt)
	if c.ExpiresAt.IsZero() || c.EnrolledAt.IsZero() || lifetime <= 0 {
		return false, fmt.Errorf("the node's agent principal %s does not record its lifetime (enrolled %s, expires %s), so its renewal cannot be timed",
			c.AgentID, c.EnrolledAt.Format(time.RFC3339), c.ExpiresAt.Format(time.RFC3339))
	}
	return 3*c.ExpiresAt.Sub(now) < lifetime, nil
}
