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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/nodesigner"
)

// tokenWorld is a node whose platform mints a fresh, numbered token pair
// valid for ttl at every exchange, on a clock the test moves.
type tokenWorld struct {
	mu        sync.Mutex
	now       time.Time
	ttl       time.Duration
	exchanges atomic.Int32
	creds     map[string]*auth.AgentCredential // agent id -> stored credential; nil entry: removed
	active    string                           // the agent id the store's active slot names
	gate      chan struct{}                    // when set, every exchange waits on it
	fail      func(n int32) error              // when set, decides each exchange's error
	waits     []time.Duration
}

func newTokenWorld(t *testing.T) (*tokenWorld, *NodeAgent) {
	t.Helper()
	w := &tokenWorld{now: time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC), ttl: 5 * time.Minute,
		creds:  map[string]*auth.AgentCredential{"a": {TenantID: nodeTenant, AgentID: "a", RefreshCredential: "secret-a"}},
		active: "a"}
	a := &NodeAgent{PlatformURL: platform, TenantID: nodeTenant,
		lookup: func(string) (*auth.AgentCredential, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			return w.creds[w.active], nil
		},
		lookupID: func(_, id string) (*auth.AgentCredential, error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			return w.creds[id], nil
		},
		exchange: w.exchange,
		now:      w.clock,
		throttled: func(err error) (time.Duration, bool) {
			var th testThrottle
			if errors.As(err, &th) {
				return th.d, true
			}
			return 0, false
		},
		wait: func(_ context.Context, d time.Duration) bool {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.waits = append(w.waits, d)
			w.now = w.now.Add(d)
			return true
		},
	}
	require.NoError(t, a.start())
	return w, a
}

func (w *tokenWorld) clock() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now
}

func (w *tokenWorld) advance(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.now = w.now.Add(d)
}

func (w *tokenWorld) exchange(_ string, c auth.AgentCredential) (auth.AgentSigningIdentity, error) {
	if w.gate != nil {
		<-w.gate
	}
	n := w.exchanges.Add(1)
	if w.fail != nil {
		if err := w.fail(n); err != nil {
			return auth.AgentSigningIdentity{}, err
		}
	}
	id := uri(c.AgentID)
	exp := w.clock().Add(w.ttl)
	return auth.AgentSigningIdentity{Token: jwtFor(id, exp, n), SPIFFEID: id, TrustDomain: td,
		UploadToken: jwtFor(id, exp.Add(time.Hour), n)}, nil
}

// jwtFor is an unsigned token naming sub that expires at exp (all the node
// reads of the exchange's tokens), numbered so two exchanges never mint the
// same bytes.
func jwtFor(sub string, exp time.Time, n int32) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	return enc(map[string]string{"alg": "ES256"}) + "." + enc(map[string]any{"sub": sub, "exp": exp.Unix(), "n": n}) + ".sig"
}

// N signings inside the token's lifetime cost the one exchange start made.
func TestNodeAgentReusesItsTokenWithinItsLifetime(t *testing.T) {
	w, a := newTokenWorld(t)
	first, err := a.Exchange(context.Background(), uri("a"))
	require.NoError(t, err)
	for range 50 {
		w.advance(time.Second)
		got, err := a.Exchange(context.Background(), uri("a"))
		require.NoError(t, err)
		assert.Equal(t, first.Token, got.Token)
		assert.True(t, got.Cached)
	}
	assert.EqualValues(t, 1, w.exchanges.Load(), "one exchange for every signing inside the lifetime")
}

// Concurrent launches for one agent share one in-flight exchange.
func TestNodeAgentConcurrentSigningsShareOneExchange(t *testing.T) {
	w, a := newTokenWorld(t)
	a.Invalidate(uri("a")) // start's token gone: the next signings must exchange
	w.gate = make(chan struct{})
	const n = 32
	var wg sync.WaitGroup
	tokens := make([]string, n)
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, err := a.Exchange(context.Background(), uri("a"))
			tokens[i], errs[i] = id.Token, err
		}()
	}
	deadline := time.Now().Add(10 * time.Second)
	for a.cache.waiting() < n-1 { // every caller but the leader is parked on the flight
		require.True(t, time.Now().Before(deadline), "callers never joined one flight")
		runtime.Gosched()
	}
	close(w.gate)
	wg.Wait()
	for i := range n {
		require.NoError(t, errs[i])
		assert.Equal(t, tokens[0], tokens[i])
	}
	assert.EqualValues(t, 2, w.exchanges.Load(), "start's exchange plus one shared by all 32")
}

// A token is used until about 80% of its life, and never with less than
// the margin a Fulcio leaf needs; then it is exchanged again.
func TestNodeAgentRefreshesATokenNearExpiry(t *testing.T) {
	w, a := newTokenWorld(t)
	w.ttl = time.Hour
	a.Invalidate(uri("a"))
	_, err := a.Exchange(context.Background(), uri("a"))
	require.NoError(t, err)
	w.advance(47 * time.Minute) // 78% of an hour: still good
	got, err := a.Exchange(context.Background(), uri("a"))
	require.NoError(t, err)
	assert.True(t, got.Cached)
	assert.EqualValues(t, 2, w.exchanges.Load())
	w.advance(2 * time.Minute) // past 80%
	got, err = a.Exchange(context.Background(), uri("a"))
	require.NoError(t, err)
	assert.False(t, got.Cached)
	assert.EqualValues(t, 3, w.exchanges.Load())

	// The platform's five-minute signing token: 80% would leave a minute, too
	// little for a leaf, so the margin decides.
	w.ttl = 5 * time.Minute
	a.Invalidate(uri("a"))
	_, err = a.Exchange(context.Background(), uri("a"))
	require.NoError(t, err)
	w.advance(5*time.Minute - tokenMinRemaining - time.Second)
	got, err = a.Exchange(context.Background(), uri("a"))
	require.NoError(t, err)
	assert.True(t, got.Cached)
	w.advance(2 * time.Second)
	got, err = a.Exchange(context.Background(), uri("a"))
	require.NoError(t, err)
	assert.False(t, got.Cached, "a token with less than the leaf margin left is not handed out")
}

// A token the platform's Fulcio or Archivista refused (401) is forgotten:
// the next signing exchanges again.
func TestNodeAgentInvalidateForcesAFreshExchange(t *testing.T) {
	w, a := newTokenWorld(t)
	before, err := a.Exchange(context.Background(), uri("a"))
	require.NoError(t, err)
	a.Invalidate(uri("a"))
	after, err := a.Exchange(context.Background(), uri("a"))
	require.NoError(t, err)
	assert.NotEqual(t, before.Token, after.Token)
	assert.False(t, after.Cached)
	assert.EqualValues(t, 2, w.exchanges.Load())
}

// Two agents never share a token: the cache is keyed by tenant, agent and
// the credential itself, and a hit must answer for the principal asked.
func TestNodeAgentNeverSharesATokenBetweenAgents(t *testing.T) {
	w, a := newTokenWorld(t)
	w.creds["b"] = &auth.AgentCredential{TenantID: nodeTenant, AgentID: "b", RefreshCredential: "secret-b"}

	// The predecessor slot holds b: its token is its own.
	a.prev = &pinned{spiffeID: uri("b"), agentID: "b", expiresAt: w.clock().Add(time.Hour)}
	ida, err := a.Exchange(context.Background(), uri("a"))
	require.NoError(t, err)
	idb, err := a.Exchange(context.Background(), uri("b"))
	require.NoError(t, err)
	assert.NotEqual(t, ida.Token, idb.Token)
	assert.Equal(t, uri("b"), idb.SPIFFEID)
	idb2, err := a.Exchange(context.Background(), uri("b"))
	require.NoError(t, err)
	assert.Equal(t, idb.Token, idb2.Token, "b reuses b's token")
	ida2, err := a.Exchange(context.Background(), uri("a"))
	require.NoError(t, err)
	assert.Equal(t, ida.Token, ida2.Token, "and a still has a's")

	// The store's active slot swapped to b under the node: a's token is not
	// handed out for b's credential, and b is refused for a's launches.
	w.mu.Lock()
	w.active = "b"
	w.mu.Unlock()
	_, err = a.Exchange(context.Background(), uri("a"))
	require.ErrorContains(t, err, "not the")

	// The same agent id re-enrolled with another credential is another key.
	w.mu.Lock()
	w.active = "a"
	w.creds["a"] = &auth.AgentCredential{TenantID: nodeTenant, AgentID: "a", RefreshCredential: "secret-a2"}
	w.mu.Unlock()
	before := w.exchanges.Load()
	ida3, err := a.Exchange(context.Background(), uri("a"))
	require.NoError(t, err)
	assert.False(t, ida3.Cached)
	assert.Equal(t, before+1, w.exchanges.Load())
}

// An agent removed from the node's store, or locally expired, loses its
// cached token at once: nothing is signed on its behalf from the cache.
func TestNodeAgentDropsTheTokenOfARevokedAgent(t *testing.T) {
	t.Run("removed from the store", func(t *testing.T) {
		w, a := newTokenWorld(t)
		_, err := a.Exchange(context.Background(), uri("a"))
		require.NoError(t, err)
		require.Equal(t, 1, a.cache.size())
		w.mu.Lock()
		w.creds["a"] = nil
		w.mu.Unlock()
		_, err = a.Exchange(context.Background(), uri("a"))
		require.ErrorContains(t, err, "no agent principal is enrolled")
		assert.Equal(t, 0, a.cache.size(), "the removed agent's token is gone")
	})
	t.Run("expired on the node", func(t *testing.T) {
		w, a := newTokenWorld(t)
		w.mu.Lock()
		w.creds["a"].ExpiresAt = w.now.Add(time.Minute)
		w.mu.Unlock()
		w.fail = func(int32) error { return errors.New("agent_credential_rejected") }
		w.advance(2 * time.Minute)
		_, err := a.Exchange(context.Background(), uri("a"))
		require.Error(t, err, "a credential past its ceiling is not served from the cache")
		assert.Equal(t, 0, a.cache.size())
	})
	t.Run("rejected by the platform", func(t *testing.T) {
		w, a := newTokenWorld(t)
		a.Invalidate(uri("a"))
		w.fail = func(int32) error { return errors.New("agent_credential_rejected") }
		_, err := a.Exchange(context.Background(), uri("a"))
		require.Error(t, err)
		assert.Equal(t, 0, a.cache.size())
	})
}

// A 429 from the platform is waited out once, for its Retry-After, when
// that is short; a long one fails the signing at once with the wait named.
func TestNodeAgentWaitsOutAShortThrottle(t *testing.T) {
	t.Run("short", func(t *testing.T) {
		w, a := newTokenWorld(t)
		a.Invalidate(uri("a"))
		w.fail = func(n int32) error {
			if n == 2 {
				return testThrottle{3 * time.Second}
			}
			return nil
		}
		_, err := a.Exchange(context.Background(), uri("a"))
		require.NoError(t, err)
		assert.Equal(t, []time.Duration{3 * time.Second}, w.waits)
		assert.EqualValues(t, 3, w.exchanges.Load())
	})
	t.Run("long", func(t *testing.T) {
		w, a := newTokenWorld(t)
		a.Invalidate(uri("a"))
		w.fail = func(int32) error { return testThrottle{maxThrottleWait + time.Minute} }
		_, err := a.Exchange(context.Background(), uri("a"))
		var th *nodesigner.ThrottledError
		require.ErrorAs(t, err, &th)
		assert.Equal(t, maxThrottleWait+time.Minute, th.RetryAfter)
		assert.Empty(t, w.waits)
		w.advance(30 * time.Second)
		_, err = a.Exchange(context.Background(), uri("a"))
		require.ErrorAs(t, err, &th)
		assert.Equal(t, maxThrottleWait+30*time.Second, th.RetryAfter, "the window counts down; no new attempt inside it")
		assert.EqualValues(t, 2, w.exchanges.Load())
	})
	t.Run("twice", func(t *testing.T) {
		w, a := newTokenWorld(t)
		a.Invalidate(uri("a"))
		w.fail = func(int32) error { return testThrottle{time.Second} }
		_, err := a.Exchange(context.Background(), uri("a"))
		var th *nodesigner.ThrottledError
		require.ErrorAs(t, err, &th)
		assert.Len(t, w.waits, 1, "one wait, then the refusal")
		assert.EqualValues(t, 3, w.exchanges.Load())
	})
	t.Run("no Retry-After", func(t *testing.T) {
		w, a := newTokenWorld(t)
		a.Invalidate(uri("a"))
		w.fail = func(int32) error { return testThrottle{0} }
		_, err := a.Exchange(context.Background(), uri("a"))
		var th *nodesigner.ThrottledError
		require.ErrorAs(t, err, &th)
		assert.Equal(t, defaultThrottle, th.RetryAfter, "a 429 without a usable Retry-After holds for the default")
	})
}

// While the platform throttles an agent, concurrent signings make exactly
// one exchange attempt, and none until Retry-After passes.
func TestNodeAgentThrottleHoldsEverySignerOffThePlatform(t *testing.T) {
	w, a := newTokenWorld(t)
	a.Invalidate(uri("a"))
	retry := maxThrottleWait + time.Minute
	w.fail = func(int32) error { return testThrottle{retry} }
	w.gate = make(chan struct{})
	const n = 20
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = a.Exchange(context.Background(), uri("a"))
		}()
	}
	deadline := time.Now().Add(10 * time.Second)
	for a.cache.waiting() < n-1 {
		require.True(t, time.Now().Before(deadline), "callers never joined one flight")
		runtime.Gosched()
	}
	close(w.gate)
	wg.Wait()
	for _, err := range errs {
		var th *nodesigner.ThrottledError
		require.ErrorAs(t, err, &th)
	}
	assert.EqualValues(t, 2, w.exchanges.Load(), "start's exchange plus one attempt for all 20")
	for range n {
		_, err := a.Exchange(context.Background(), uri("a"))
		require.Error(t, err)
	}
	assert.EqualValues(t, 2, w.exchanges.Load(), "no attempt inside the Retry-After window")

	w.fail = nil
	w.advance(retry)
	_, err := a.Exchange(context.Background(), uri("a"))
	require.NoError(t, err)
	assert.EqualValues(t, 3, w.exchanges.Load())
}

type testThrottle struct{ d time.Duration }

func (e testThrottle) Error() string { return fmt.Sprintf("HTTP 429, retry after %s", e.d) }
