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

// jade:ring local

package nodeserve

import (
	"context"
	"crypto"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/noderenew"
)

// The tests of docs/design/planned/node-principal-renewal.md section 9,
// "Tests for 4b", over a fake store and platform: the node holds a, renews to
// b, and the platform answers every exchange for the agent the credential
// names, unless a test makes it lie.

const (
	platform = "https://platform.example"
	td       = "td"
)

func uri(agent string) string { return "spiffe://" + td + "/tenant/" + nodeTenant + "/agent/" + agent }

var t0 = time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)

// world is the node's store and the platform, in memory.
type world struct {
	now       time.Time
	active    map[string]auth.AgentCredential
	pending   map[string]auth.AgentCredential
	answerAs  map[string]string // agent id -> the SPIFFE ID its exchange answers, if not its own
	renewErr  error
	saveErr   error
	successor string
	renewals  []string // agent ids renewed
}

func newWorld() *world {
	return &world{
		now: t0,
		active: map[string]auth.AgentCredential{"a": {PlatformURL: platform, TenantID: nodeTenant, AgentID: "a",
			EnrolledAt: t0.Add(-6 * time.Hour), ExpiresAt: t0.Add(2 * time.Hour), CredentialKind: auth.CredentialKindDeviceKey}},
		pending:   map[string]auth.AgentCredential{},
		answerAs:  map[string]string{},
		successor: "b",
	}
}

func (w *world) newest(string) (*auth.AgentCredential, error) {
	var best *auth.AgentCredential
	for _, c := range w.active {
		if best == nil || c.EnrolledAt.After(best.EnrolledAt) {
			c := c
			best = &c
		}
	}
	return best, nil
}

func (w *world) byID(_ string, id string) (*auth.AgentCredential, error) {
	c, ok := w.active[id]
	if !ok {
		return nil, nil
	}
	return &c, nil
}

func (w *world) exchange(_ string, c auth.AgentCredential) (auth.AgentSigningIdentity, error) {
	if !w.now.Before(c.ExpiresAt) {
		return auth.AgentSigningIdentity{}, errors.New("agent_credential_rejected: expired")
	}
	id := uri(c.AgentID)
	if as, ok := w.answerAs[c.AgentID]; ok {
		id = as
	}
	return auth.AgentSigningIdentity{Token: "tok-" + c.AgentID, SPIFFEID: id, TrustDomain: strings.Split(strings.TrimPrefix(id, "spiffe://"), "/")[0]}, nil
}

// redeem is auth.RedeemPendingAgentAs over the fake store.
func (w *world) redeem(p string, expected auth.AgentCredential, spiffeID string) (auth.AgentSigningIdentity, error) {
	c, ok := w.pending[expected.AgentID]
	if !ok {
		return auth.AgentSigningIdentity{}, errors.New("no pending credential")
	}
	id, err := w.exchange(p, c)
	if err != nil {
		return auth.AgentSigningIdentity{}, err
	}
	delete(w.pending, c.AgentID)
	if id.SPIFFEID != spiffeID {
		return auth.AgentSigningIdentity{}, errors.New("answered for another identity; not promoted")
	}
	w.active[c.AgentID] = c
	return id, nil
}

func (w *world) save(c auth.AgentCredential) error {
	if w.saveErr != nil {
		return w.saveErr
	}
	w.pending[c.AgentID] = c
	return nil
}

func (w *world) Renew(_ context.Context, _ crypto.Signer, tenant, _ string, agentID string) (*noderenew.Renewed, error) {
	w.renewals = append(w.renewals, agentID)
	if w.renewErr != nil {
		return nil, w.renewErr
	}
	return &noderenew.Renewed{TenantID: tenant, AgentID: w.successor, ExpiresAt: w.now.Add(8 * time.Hour), Credential: "secret-" + w.successor}, nil
}

// node starts a NodeAgent over w, pinned to whatever the store holds.
func (w *world) node(t *testing.T) *NodeAgent {
	t.Helper()
	a := &NodeAgent{PlatformURL: platform, TenantID: nodeTenant,
		lookup: w.newest, lookupID: w.byID, exchange: w.exchange, save: w.save, redeem: w.redeem,
		now: func() time.Time { return w.now }}
	require.NoError(t, a.start())
	a.renewal = &Renewal{Renewer: w, RegistrationID: "reg"}
	return a
}

func signAs(t *testing.T, a *NodeAgent, principal string) error {
	t.Helper()
	id, err := a.Exchange(context.Background(), principal)
	if err == nil {
		require.Equal(t, principal, id.SPIFFEID, "a launch signs as the principal its receipt names")
	}
	return err
}

func principal(t *testing.T, a *NodeAgent) string {
	t.Helper()
	p, err := a.Principal("agent1")
	require.NoError(t, err)
	return p
}

// Rule 1: nothing happens while more than a third of the lifetime remains.
func TestRenewalWaitsForTheLastThirdOfTheLifetime(t *testing.T) {
	w := newWorld()
	a := w.node(t)
	w.now = t0.Add(-41 * time.Minute) // 2h41m of 8h left: more than a third
	renewed, err := a.RenewIfDue(context.Background())
	require.NoError(t, err)
	require.False(t, renewed)
	require.Empty(t, w.renewals)
	require.Equal(t, uri("a"), principal(t, a))

	w.now = t0.Add(-39 * time.Minute) // 2h39m left: less than a third
	renewed, err = a.RenewIfDue(context.Background())
	require.NoError(t, err)
	require.True(t, renewed)
}

// A successor obtained by noderenew and activated for the expected SPIFFE ID
// moves the pin; receipts after the switch name the successor.
func TestARenewedSuccessorMovesThePin(t *testing.T) {
	w := newWorld()
	a := w.node(t)
	renewed, err := a.RenewIfDue(context.Background())
	require.NoError(t, err)
	require.True(t, renewed)
	require.Equal(t, []string{"a"}, w.renewals, "the node renews its own pinned principal")
	require.Equal(t, uri("b"), principal(t, a))
	require.NoError(t, signAs(t, a, uri("b")))
	require.Equal(t, td, a.pin.trustDomain)
	require.Equal(t, "secret-b", w.active["b"].RefreshCredential)
	require.Equal(t, td, w.active["b"].TrustDomain, "the successor is held to the predecessor's trust domain")
}

// A principal already past expiry still renews while the registration is live.
func TestAnExpiredPrincipalStillRenews(t *testing.T) {
	w := newWorld()
	a := w.node(t)
	w.now = t0.Add(3 * time.Hour)
	renewed, err := a.RenewIfDue(context.Background())
	require.NoError(t, err)
	require.True(t, renewed)
	require.Equal(t, uri("b"), principal(t, a))
}

// A different agent id written into the store (same tenant, no renewal) is
// still refused at the next exchange.
func TestAPrincipalWrittenIntoTheStoreIsStillRefused(t *testing.T) {
	w := newWorld()
	a := w.node(t)
	w.active["x"] = auth.AgentCredential{PlatformURL: platform, TenantID: nodeTenant, AgentID: "x", EnrolledAt: t0, ExpiresAt: t0.Add(8 * time.Hour)}
	require.ErrorContains(t, signAs(t, a, uri("a")), "not the")
	require.Error(t, signAs(t, a, uri("x")), "a principal the node never renewed to is not admitted")
	require.Equal(t, uri("a"), principal(t, a))
}

// A successor whose activation answers for any other SPIFFE ID (another agent
// or trust domain) leaves the predecessor pinned, is never promoted, and a
// node restarted at that point pins the predecessor.
func TestASuccessorAnsweringForAnotherIdentityIsNeverPromoted(t *testing.T) {
	for name, as := range map[string]string{
		"another agent":        uri("c"),
		"another trust domain": "spiffe://elsewhere/tenant/" + nodeTenant + "/agent/b",
		"another tenant":       "spiffe://" + td + "/tenant/" + otherTenant + "/agent/b",
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			a := w.node(t)
			w.answerAs["b"] = as
			renewed, err := a.RenewIfDue(context.Background())
			require.Error(t, err)
			require.False(t, renewed)
			require.Equal(t, uri("a"), principal(t, a))
			require.NoError(t, signAs(t, a, uri("a")), "the predecessor keeps signing")
			require.Error(t, signAs(t, a, as))
			require.NotContains(t, w.active, "b")
			require.Empty(t, w.pending, "the refused successor is discarded")

			restarted := w.node(t)
			require.Equal(t, uri("a"), principal(t, restarted))
		})
	}
}

// A failed renewal, save or activation leaves the predecessor signing.
func TestAFailedRenewalLeavesThePredecessorSigning(t *testing.T) {
	for name, fail := range map[string]func(w *world, a *NodeAgent){
		"renewal refused": func(w *world, _ *NodeAgent) { w.renewErr = noderenew.ErrRefused },
		"save failed":     func(w *world, _ *NodeAgent) { w.saveErr = errors.New("disk full") },
		"same agent back": func(w *world, _ *NodeAgent) { w.successor = "a" },
		"activation refused": func(_ *world, a *NodeAgent) {
			a.redeem = func(string, auth.AgentCredential, string) (auth.AgentSigningIdentity, error) {
				return auth.AgentSigningIdentity{}, errors.New("agent_credential_rejected")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			a := w.node(t)
			fail(w, a)
			renewed, err := a.RenewIfDue(context.Background())
			require.Error(t, err)
			require.False(t, renewed)
			require.Equal(t, uri("a"), principal(t, a))
			require.NoError(t, signAs(t, a, uri("a")))
		})
	}
}

// A launch begun under the predecessor signs as the predecessor after the
// switch, until the predecessor expires; a launch naming any third ID is
// refused, and a second renewal drops the first predecessor.
func TestInFlightLaunchesKeepThePredecessorUntilItExpires(t *testing.T) {
	w := newWorld()
	a := w.node(t)
	renewed, err := a.RenewIfDue(context.Background())
	require.NoError(t, err)
	require.True(t, renewed)

	require.NoError(t, signAs(t, a, uri("a")), "an in-flight launch keeps its principal")
	require.NoError(t, signAs(t, a, uri("b")))
	require.Error(t, signAs(t, a, uri("c")), "no third ID")

	w.now = t0.Add(2 * time.Hour)
	require.ErrorContains(t, signAs(t, a, uri("a")), "expired")
	require.NoError(t, signAs(t, a, uri("b")))

	// b's last third: renew again, to c. a is no longer admitted at all.
	w.now = t0.Add(6 * time.Hour)
	w.successor = "c"
	renewed, err = a.RenewIfDue(context.Background())
	require.NoError(t, err)
	require.True(t, renewed)
	require.Equal(t, []string{"a", "b"}, w.renewals)
	require.Equal(t, uri("c"), principal(t, a))
	require.NoError(t, signAs(t, a, uri("b")))
	require.ErrorContains(t, signAs(t, a, uri("a")), "not the node's")
}

// A node with no renewal configured never renews, and says so.
func TestANodeWithoutRenewalDoesNotRenew(t *testing.T) {
	w := newWorld()
	a := w.node(t)
	a.renewal = nil
	_, err := a.RenewIfDue(context.Background())
	require.ErrorIs(t, err, ErrRenewalUnavailable)
	require.Empty(t, w.renewals)
}

// A principal whose lifetime the store does not record cannot be timed, so it
// is not renewed blindly.
func TestAPrincipalWithNoRecordedLifetimeIsNotRenewed(t *testing.T) {
	w := newWorld()
	c := w.active["a"]
	c.ExpiresAt = time.Time{}
	w.active["a"] = c
	w.answerAs = map[string]string{}
	a := &NodeAgent{PlatformURL: platform, TenantID: nodeTenant, lookup: w.newest, lookupID: w.byID,
		exchange: func(string, auth.AgentCredential) (auth.AgentSigningIdentity, error) {
			return auth.AgentSigningIdentity{SPIFFEID: uri("a"), TrustDomain: td}, nil
		}, now: func() time.Time { return w.now }}
	require.NoError(t, a.start())
	a.renewal = &Renewal{Renewer: w, RegistrationID: "reg"}
	_, err := a.RenewIfDue(context.Background())
	require.ErrorContains(t, err, "lifetime")
	require.Empty(t, w.renewals)
}
