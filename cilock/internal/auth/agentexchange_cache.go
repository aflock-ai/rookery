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

package auth

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"time"
)

// One cilock process exchanges its agent credential once and reuses what the
// platform minted for every call while it is valid: the signer, the sign
// token, the admitted-head read. The platform budgets exchanges per source
// address (a burst of 10, 30 a minute), and many agents behind one address
// exhausted it at three exchanges per attest, which turned into checkpoints
// dropped on a 429.

// exchangeReuseMargin is how long before the earliest expiry a cached
// identity stops being handed out, so a caller never starts a request with a
// token that dies in flight.
const exchangeReuseMargin = 60 * time.Second

// ExchangeNow is the cache's clock. Tests that move the signer's clock
// move it too.
var ExchangeNow = time.Now

// exchangeKey names one agent at one platform for one resource. The trust
// domain pin is not part of it: the first exchange pins what the platform
// answered, and a later call carrying that pin reuses the identity it pinned,
// which cachedExchangeFor checks.
type exchangeKey struct {
	platform, tenant, agent, resource string
}

type cachedExchange struct {
	id    AgentSigningIdentity
	until time.Time
}

// exchangeCache holds the process's exchanged identities. Its lock is held
// across an exchange, so concurrent callers of one key make one exchange.
var exchangeCache struct {
	sync.Mutex
	m map[exchangeKey]cachedExchange
}

func keyFor(platformURL string, cred AgentCredential, resource string) exchangeKey {
	return exchangeKey{NormalizeURL(platformURL), cred.TenantID, cred.AgentID, resource}
}

// cachedExchangeFor returns the cached identity for the key while it is
// valid and answers to pin (the caller's trust-domain pin, "" for none),
// else runs exchange and caches its answer until the earliest expiry of the
// tokens it carries. fresh always exchanges. An identity whose signing token
// names no expiry is not cached.
func cachedExchangeFor(key exchangeKey, pin string, fresh bool, exchange func() (AgentSigningIdentity, error)) (AgentSigningIdentity, error) {
	exchangeCache.Lock()
	defer exchangeCache.Unlock()
	if c, ok := exchangeCache.m[key]; ok && !fresh && ExchangeNow().Before(c.until) && (pin == "" || pin == c.id.TrustDomain) {
		return c.id, nil
	}
	id, err := exchange()
	if err != nil {
		return id, err
	}
	if until, ok := reusableUntil(id); ok {
		if exchangeCache.m == nil {
			exchangeCache.m = map[exchangeKey]cachedExchange{}
		}
		exchangeCache.m[key] = cachedExchange{id: id, until: until}
	} else {
		delete(exchangeCache.m, key)
	}
	return id, nil
}

// reusableUntil is the earliest expiry among id's tokens, less the margin.
// The signing token must name one; a bearer that is a JWT with an expiry
// shortens it, and an opaque bearer is taken to live as long as the signing
// token, which the platform mints beside it.
func reusableUntil(id AgentSigningIdentity) (time.Time, bool) {
	until, ok := tokenExpiry(id.Token)
	if !ok {
		return time.Time{}, false
	}
	for _, t := range []string{id.UploadToken, id.MCPToken} {
		if exp, ok := tokenExpiry(t); ok && exp.Before(until) {
			until = exp
		}
	}
	return until.Add(-exchangeReuseMargin), true
}

// tokenExpiry reads a JWT's exp claim without verifying it: the exchange
// already checked the token, and this only decides how long to reuse it.
func tokenExpiry(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp *int64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp == nil {
		return time.Time{}, false
	}
	return time.Unix(*claims.Exp, 0), true
}

// ResetAgentExchangeCache empties the process's exchange cache, so the next
// call exchanges. Tests that count exchanges call it.
func ResetAgentExchangeCache() {
	exchangeCache.Lock()
	defer exchangeCache.Unlock()
	exchangeCache.m = nil
}
