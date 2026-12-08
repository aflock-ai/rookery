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

package workspacelink

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"
)

// Grant is the claim set of the platform-signed token (pushgate-compute.md
// 4.6) that this package acts on. Tenant, agent principal and the two
// endpoints belong to the transport layer, which checks them at the handshake.
type Grant struct {
	ID            string    // unique per grant; a node accepts each ID once
	WorkspaceID   string    // the workspace this grant is for
	NodeKeyDigest string    // lowercase hex SHA-256 of the node's link key
	Sha           string    // the commit the step runs at
	Step          string    // the step name the agent may run
	ExpiresAt     time.Time // short-lived (5 minutes)
}

// Verifier checks the token's signature and returns its claims. The real one
// verifies the platform's ES384 signature offline against the platform JWKS;
// it need not check expiry or the identity claims, Node does (Node.checkGrant).
type Verifier interface {
	Verify(ctx context.Context, token string) (Grant, error)
}

var (
	stepRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	shaRE  = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	hexRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	idRE   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

// ValidStep reports whether s is a legal step name.
func ValidStep(s string) bool { return stepRE.MatchString(s) }

// ErrGrant wraps every grant refusal.
var ErrGrant = errors.New("workspacelink: grant")

func grantErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrGrant, fmt.Sprintf(format, args...))
}

// checkGrant refuses a grant that is malformed, expired, or names another
// workspace or another node key. Every field the decision depends on is
// compared, and the zero value of any of them is a refusal.
func (n *Node) checkGrant(g Grant) error {
	switch {
	case !idRE.MatchString(g.ID):
		return grantErr("id is missing or malformed")
	case !shaRE.MatchString(g.Sha):
		return grantErr("sha %q is not a full lowercase hex object id", g.Sha)
	case !ValidStep(g.Step):
		return grantErr("step %q is not a legal step name", g.Step)
	case !hexRE.MatchString(g.NodeKeyDigest):
		return grantErr("node key digest is missing or malformed")
	case g.WorkspaceID == "":
		return grantErr("workspace id is missing")
	case g.ExpiresAt.IsZero():
		return grantErr("expiry is missing")
	}
	if g.WorkspaceID != n.WorkspaceID {
		return grantErr("grant is for workspace %q, this node is %q", g.WorkspaceID, n.WorkspaceID)
	}
	if g.NodeKeyDigest != n.NodeKeyDigest {
		return grantErr("grant names node key %s, this node's is %s", g.NodeKeyDigest, n.NodeKeyDigest)
	}
	now := n.now()
	if !now.Before(g.ExpiresAt) {
		return grantErr("grant expired at %s (now %s)", g.ExpiresAt.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	return nil
}

// usedGrants remembers accepted grant IDs until they expire, so a captured
// grant cannot start a second job. It is bounded by the 5 minute lifetime.
type usedGrants struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// claim records id and reports false if it was already claimed.
func (u *usedGrants) claim(id string, expires, now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.seen == nil {
		u.seen = map[string]time.Time{}
	}
	for k, exp := range u.seen {
		if !now.Before(exp) {
			delete(u.seen, k)
		}
	}
	if _, dup := u.seen[id]; dup {
		return false
	}
	u.seen[id] = expires
	return true
}
