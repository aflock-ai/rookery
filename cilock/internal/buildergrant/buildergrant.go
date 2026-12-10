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

// Package buildergrant is the node's half of the builder grant (docs/design/planned/cilockd-builder-grant-p2.md G4,
// G5 and §7.3, G9): the node reads its own grant at start and every ten minutes, verifies it with
// boundaryjudge.VerifyBuilderGrant against the platform's trust, and holds it only while the last read verified. An
// error is never a grant, and nothing stale is kept: a read that fails clears what the last one held.
package buildergrant

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/standards/boundaryjudge"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
)

const (
	// ReasonNone: the platform verifiably holds no live grant for this node (404, or a verified revocation).
	ReasonNone = "the node holds no builder grant"
	// ReasonUnreadable: the grant could not be read or did not verify (G4's FAIL_OPEN rule: an error is never a grant).
	ReasonUnreadable = "the builder grant could not be read"
	// Every is how often the node reads its grant again (L3 doc §4.5).
	Every = 10 * time.Minute
)

// Fetch reads the node's newest grant statement: the envelope's JSON and true, or false when the platform
// verifiably holds none (404). Any other answer is an error.
type Fetch func(ctx context.Context) (envelope []byte, found bool, err error)

// Trust is what a grant must verify under: the platform anchor, its signer identity and TSA, and this node.
type Trust struct {
	Anchor []*x509.Certificate
	Signer boundaryjudge.Signer
	TSA    []timestamp.TimestampVerifier
	Node   boundaryjudge.GrantNode
}

// Holder is the node's current grant. The zero value holds none, with ReasonUnreadable until the first read.
type Holder struct {
	// refresh lets one read run at a time, so an older read never lands after a newer one.
	refresh sync.Mutex
	mu      sync.RWMutex
	grant   *nodeevidence.NodeBuilderGrantStatement
	reason  string
}

// Current is a copy of the verified grant the last read produced, or false and why there is none. The copy shares
// nothing with the holder, so a caller cannot change what the next caller is told.
func (h *Holder) Current() (nodeevidence.NodeBuilderGrantStatement, bool, string) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.grant == nil {
		if h.reason == "" {
			return nodeevidence.NodeBuilderGrantStatement{}, false, ReasonUnreadable
		}
		return nodeevidence.NodeBuilderGrantStatement{}, false, h.reason
	}
	return clone(*h.grant), true, ""
}

func clone(st nodeevidence.NodeBuilderGrantStatement) nodeevidence.NodeBuilderGrantStatement {
	p := &st.Predicate
	p.RunnerIDs = slices.Clone(p.RunnerIDs)
	p.GitHubGroups = slices.Clone(p.GitHubGroups)
	p.RefAllowlist = slices.Clone(p.RefAllowlist)
	if p.RevokedAt != nil {
		at := *p.RevokedAt
		p.RevokedAt = &at
	}
	return st
}

// Refresh reads once and replaces what the holder held with what that read established. It answers the error of a
// read that established nothing, for the caller's log; the holder already says so. Refreshes run one at a time.
func (h *Holder) Refresh(ctx context.Context, fetch Fetch, trust Trust) error {
	h.refresh.Lock()
	defer h.refresh.Unlock()
	st, reason, err := read(ctx, fetch, trust)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.grant, h.reason = nil, reason
	if reason == "" {
		h.grant = &st
	}
	return err
}

// Run refreshes at once and then every interval until ctx ends. onErr, when set, sees each read that failed.
func (h *Holder) Run(ctx context.Context, fetch Fetch, trust Trust, interval time.Duration, onErr func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := h.Refresh(ctx, fetch, trust); err != nil && onErr != nil {
			onErr(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// read is one fetch and G5. A verified grant answers an empty reason.
func read(ctx context.Context, fetch Fetch, trust Trust) (nodeevidence.NodeBuilderGrantStatement, string, error) {
	var none nodeevidence.NodeBuilderGrantStatement
	raw, found, err := fetch(ctx)
	switch {
	case err != nil:
		return none, ReasonUnreadable, err
	case !found:
		return none, ReasonNone, nil
	}
	var env dsse.Envelope
	if err = json.Unmarshal(raw, &env); err != nil {
		return none, ReasonUnreadable, errors.New("builder grant: the platform's answer is not a DSSE envelope")
	}
	st, err := boundaryjudge.VerifyBuilderGrant(env, trust.Anchor, trust.Signer, trust.TSA, trust.Node)
	switch {
	case errors.Is(err, boundaryjudge.ErrGrantRevoked):
		return none, ReasonNone, nil
	case err != nil:
		return none, ReasonUnreadable, err
	}
	return st, "", nil
}
