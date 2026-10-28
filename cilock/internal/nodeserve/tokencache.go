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
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/nodesigner"
)

// The node's exchanged tokens, held in this process's memory and nowhere
// else (alps2-node-signer.md section 5.2). Before this cache every signing
// leaf cost a credential exchange, and the platform budgets exchanges per
// source address (judge-api agent_exchange_ratelimit.go: 30 a minute, 300
// an hour, nonce and exchange alike), so a busy node was refused.
//
// A token is reused only for the credential that obtained it: the key is the
// platform, tenant and agent, plus a digest of the credential's own material,
// so a re-enrolled or swapped credential misses. A hit is still held to the
// tenant, the local expiry and the principal the launch names, exactly as a
// fresh exchange is (NodeAgent.exchangeAs).

const (
	// tokenMinRemaining is the least life a token may have left when it is
	// handed out: Fulcio caps a leaf at its token's exp, and the pipeline
	// reuses a leaf only while it has 2 minutes left (nodesigner
	// leafMinValidity), so a token handed out with less would buy leaves the
	// pipeline cannot keep.
	tokenMinRemaining = 3 * time.Minute
	// maxThrottleWait is the longest Retry-After a signing waits out before
	// trying once more; a longer one refuses as node-signer-throttled.
	maxThrottleWait = 20 * time.Second
	// defaultThrottle is the hold after a 429 that named no usable wait.
	defaultThrottle = 30 * time.Second
	// maxThrottle bounds a hold however long the platform asks for.
	maxThrottle = 10 * time.Minute
)

// tokenKey names one credential. fp is a digest, so the cache holds no
// second copy of a refresh credential.
type tokenKey struct {
	platform, tenant, agent, fp string
}

func keyFor(platformURL string, c auth.AgentCredential) tokenKey {
	h := sha256.New()
	for _, part := range []string{c.CredentialKind, c.DeviceKeyThumbprint, c.RefreshCredential, c.EnrolledAt.UTC().Format(time.RFC3339Nano)} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return tokenKey{platform: platformURL, tenant: c.TenantID, agent: c.AgentID, fp: string(h.Sum(nil))}
}

type tokenEntry struct {
	id        auth.AgentSigningIdentity
	refreshAt time.Time
}

// flight is one exchange in progress; every caller for its key waits on it.
type flight struct {
	done    chan struct{}
	id      auth.AgentSigningIdentity
	err     error
	waiters int
}

type tokenCache struct {
	mu        sync.Mutex
	entries   map[tokenKey]tokenEntry
	throttled map[tokenKey]time.Time // no exchange for the key before this
	flights   map[tokenKey]*flight
}

// get answers key's cached identity, or joins or leads the one exchange in
// flight for it. cached reports a hit. A key the platform is throttling
// answers a nodesigner.ThrottledError with the hold left, asking no one.
func (c *tokenCache) get(ctx context.Context, key tokenKey, now func() time.Time,
	exchange func() (auth.AgentSigningIdentity, error), throttle func(error) (time.Duration, bool),
) (id auth.AgentSigningIdentity, cached bool, err error) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries, c.throttled, c.flights = map[tokenKey]tokenEntry{}, map[tokenKey]time.Time{}, map[tokenKey]*flight{}
	}
	t := now()
	if e, ok := c.entries[key]; ok {
		if t.Before(e.refreshAt) {
			c.mu.Unlock()
			return e.id, true, nil
		}
		delete(c.entries, key)
	}
	if until, ok := c.throttled[key]; ok {
		if t.Before(until) {
			c.mu.Unlock()
			return auth.AgentSigningIdentity{}, false, &nodesigner.ThrottledError{RetryAfter: until.Sub(t)}
		}
		delete(c.throttled, key)
	}
	if f, ok := c.flights[key]; ok {
		f.waiters++
		c.mu.Unlock()
		select {
		case <-f.done:
			return f.id, false, f.err
		case <-ctx.Done():
			return auth.AgentSigningIdentity{}, false, ctx.Err()
		}
	}
	f := &flight{done: make(chan struct{})}
	c.flights[key] = f
	c.mu.Unlock()

	f.id, f.err = exchange()

	c.mu.Lock()
	t = now()
	switch d, isThrottle := throttle(f.err); {
	case f.err == nil:
		if at, ok := refreshAt(t, f.id); ok {
			c.dropAgent(key)
			c.entries[key] = tokenEntry{id: f.id, refreshAt: at}
		}
	case isThrottle:
		if d <= 0 {
			d = defaultThrottle
		}
		d = min(d, maxThrottle)
		c.throttled[key] = t.Add(d)
		f.err = &nodesigner.ThrottledError{RetryAfter: d}
	}
	delete(c.flights, key)
	c.mu.Unlock()
	close(f.done)
	return f.id, false, f.err
}

// dropAgent forgets every token of key's agent; the caller holds mu.
func (c *tokenCache) dropAgent(key tokenKey) {
	for k := range c.entries {
		if k.platform == key.platform && k.tenant == key.tenant && k.agent == key.agent {
			delete(c.entries, k)
		}
	}
}

// forgetAgent drops the cached tokens of one agent.
func (c *tokenCache) forgetAgent(platformURL, tenant, agent string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropAgent(tokenKey{platform: platformURL, tenant: tenant, agent: agent})
}

// forget drops the cached token of key alone.
func (c *tokenCache) forget(key tokenKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, key)
}

// forgetPrincipal drops every cached token that answers for spiffeID.
func (c *tokenCache) forgetPrincipal(spiffeID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.entries {
		if e.id.SPIFFEID == spiffeID {
			delete(c.entries, k)
		}
	}
}

// size and waiting are for tests: the tokens held, and the callers parked
// on flights.
func (c *tokenCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (c *tokenCache) waiting() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, f := range c.flights {
		n += f.waiters
	}
	return n
}

// refreshAt is when a token obtained at now stops being handed out: at 80%
// of the life the shorter of its two tokens has left, and never later than
// tokenMinRemaining before that one expires. A token whose exp cannot be
// read is not cached at all, so the node falls back to exchanging per leaf.
func refreshAt(now time.Time, id auth.AgentSigningIdentity) (time.Time, bool) {
	exp, ok := jwtExpiry(id.Token)
	if !ok {
		return time.Time{}, false
	}
	if id.UploadToken != "" {
		up, ok := jwtExpiry(id.UploadToken)
		if !ok {
			return time.Time{}, false
		}
		exp = minTime(exp, up)
	}
	at := minTime(now.Add(exp.Sub(now)*4/5), exp.Add(-tokenMinRemaining))
	return at, at.After(now)
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// jwtExpiry reads a JWT's exp claim without verifying it: the token came
// from the platform over the exchange, which already checked its subject,
// and exp here only bounds how long the node reuses it. The platform and
// Fulcio still enforce exp themselves.
func jwtExpiry(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp *json.Number `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp == nil {
		return time.Time{}, false
	}
	secs, err := claims.Exp.Int64()
	if err != nil || secs <= 0 {
		return time.Time{}, false
	}
	return time.Unix(secs, 0), true
}
