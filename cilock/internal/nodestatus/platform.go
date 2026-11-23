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

//go:build unix

package nodestatus

import (
	"context"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
)

// The platform fact: the platform's answer about this node's registration,
// asked with the node key itself (docs/design/planned/node-registration-self-read.md).
// Every failure to ask or to understand the answer is unknown; nothing here
// ever reads as registered except a live answer that names this node's
// tenant, key and recorded registration.
const (
	IDPlatform = "platform"

	itemPlatform = IDPlatform // the evidence item naming the platform asked
	itemGitoid   = "gitoid"
	itemEpoch    = "revocation_epoch"

	StateLive    = "live"
	StateRevoked = "revoked"
	StateExpired = "expired"
	StatePending = "pending"
)

// SelfRead asks the platform about the registration of the key s holds,
// in tenantID: the HTTP status and, on a 200, the decoded answer.
type SelfRead func(ctx context.Context, tenantID, keySHA256 string, s crypto.Signer) (int, nodeevidence.RegistrationSelf, error)

// PlatformAsk is how the platform fact is read. TPM is nil when the TPM
// could not be opened.
type PlatformAsk struct {
	PlatformURL string
	Offline     bool
	TPM         TPM
	Read        SelfRead
}

var errOffline = errors.New("not asked (--offline)")

// PlatformFact asks the platform about st's registration, signing with the
// node key the node_key fact loaded. It signs only with TPM access already
// in hand (interim, until cilockd's signer IPC exists: alps2-contract A1).
func PlatformFact(ctx context.Context, a PlatformAsk, st *nodeenroll.State, nodeKey Fact) Fact {
	ev := append(make([]Item, 0, 4), Item{itemPlatform, a.PlatformURL})
	key := evidenceValue(nodeKey, keySHA256)
	switch {
	case a.Offline:
		return unknown(IDPlatform, errOffline, ev...)
	case st == nil || st.TenantID == "" || st.RegistrationGitoid == "":
		return unknown(IDPlatform, errors.New("node.json records no completed registration to ask about"), ev...)
	case a.TPM == nil || nodeKey.State != StateLoaded || key == "":
		return unknown(IDPlatform, fmt.Errorf("couldn't check (needs root): the node key is %s, so nothing could sign the question", nodeKey.State), ev...)
	}
	ev = append(ev, Item{"tenant", st.TenantID})
	signer, closeKey, err := a.TPM.NodeSigner(st.Key)
	if err != nil {
		return unknown(IDPlatform, fmt.Errorf("couldn't check (needs root): %w", err), ev...)
	}
	defer closeKey()
	code, got, err := a.Read(ctx, st.TenantID, key, signer)
	return platformAnswer(code, got, err, st, key, ev)
}

func platformAnswer(code int, got nodeevidence.RegistrationSelf, err error, st *nodeenroll.State, key string, ev []Item) Fact {
	switch {
	case err != nil:
		return unknown(IDPlatform, err, ev...)
	case code == http.StatusUnauthorized:
		return unknown(IDPlatform, fmt.Errorf("the platform knows no registration this key can prove in tenant %s (never registered, deleted, the tenant is not active, or the proof was refused: check this host's clock)", st.TenantID), ev...)
	case code != http.StatusOK:
		return unknown(IDPlatform, fmt.Errorf("the platform answered HTTP %d", code), ev...)
	case got.TenantID != st.TenantID || got.KeySHA256 != key:
		f := describe(IDPlatform, StateDiffers, ev)
		f.Why = fmt.Sprintf("the platform answered for tenant %q and key %q, not this node's", got.TenantID, got.KeySHA256)
		return f
	}
	switch got.State {
	case nodeevidence.SelfLive:
		if got.RegistrationGitoid != st.RegistrationGitoid {
			f := describe(IDPlatform, StateDiffers, append(ev, Item{itemGitoid, got.RegistrationGitoid}))
			f.Why = "node.json records registration " + st.RegistrationGitoid
			return f
		}
		return describe(IDPlatform, StateLive, append(ev, Item{itemGitoid, got.RegistrationGitoid}, Item{"not_after", stamp(got.NotAfter)}, Item{itemEpoch, epoch(got.RevocationEpoch)}))
	case nodeevidence.SelfRevoked:
		return describe(IDPlatform, StateRevoked, append(ev, Item{"revoked_at", stamp(got.RevokedAt)}))
	case nodeevidence.SelfExpired:
		return describe(IDPlatform, StateExpired, append(ev, Item{"not_after", stamp(got.NotAfter)}))
	case nodeevidence.SelfPending:
		return describe(IDPlatform, StatePending, ev)
	}
	return unknown(IDPlatform, fmt.Errorf("the platform answered a state status does not know: %q", got.State), ev...)
}

func stamp(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

// epoch shows a revocation epoch as read: "not reported" when an older
// platform sent none, never a false 0.
func epoch(n *int64) string {
	if n == nil {
		return "not reported"
	}
	return strconv.FormatInt(*n, 10)
}

func evidenceValue(f Fact, key string) string {
	for _, it := range f.Evidence {
		if it.Key == key {
			return it.Value
		}
	}
	return ""
}

// selfReadTimeout bounds the whole read; maxSelfAnswer bounds the body.
const (
	selfReadTimeout = 10 * time.Second
	maxSelfAnswer   = 64 << 10
)

// NewSelfRead is the platform's self-read over https (or loopback http): a
// fresh proof per call, no redirect followed, the body read through a limit.
func NewSelfRead(platformURL string) SelfRead {
	hc := &http.Client{Timeout: selfReadTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := strings.TrimRight(platformURL, "/")
	return func(ctx context.Context, tenantID, keySHA256 string, s crypto.Signer) (int, nodeevidence.RegistrationSelf, error) {
		var got nodeevidence.RegistrationSelf
		if err := config.RequireSecurePlatformURL(platformURL); err != nil {
			return 0, got, err
		}
		proof, err := selfProof(s, base, tenantID, keySHA256, time.Now())
		if err != nil {
			return 0, got, err
		}
		q := url.Values{nodeevidence.QueryTenantID: {tenantID}, "key_sha256": {keySHA256}}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+nodeevidence.PathRegistrationSelf+"?"+q.Encode(), nil)
		if err != nil {
			return 0, got, err
		}
		req.Header.Set(nodeevidence.HeaderNodeProof, proof)
		resp, err := hc.Do(req)
		if err != nil {
			return 0, got, fmt.Errorf("asking the platform: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxSelfAnswer+1))
		switch {
		case err != nil:
			return 0, got, fmt.Errorf("reading the platform's answer: %w", err)
		case len(body) > maxSelfAnswer:
			return 0, got, errors.New("the platform's answer is larger than any registration answer")
		case resp.StatusCode != http.StatusOK:
			return resp.StatusCode, got, nil
		}
		if err := json.Unmarshal(body, &got); err != nil {
			return 0, got, fmt.Errorf("the platform's answer does not decode: %w", err)
		}
		return resp.StatusCode, got, nil
	}
}

func selfProof(s crypto.Signer, base, tenantID, keySHA256 string, now time.Time) (string, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	payload, err := json.Marshal(nodeevidence.NodeSelfClaims{Htm: http.MethodGet, Htu: base + nodeevidence.PathRegistrationSelf,
		TenantID: tenantID, KeySHA256: keySHA256, Iat: now.Unix(), Jti: base64.RawURLEncoding.EncodeToString(jti)})
	if err != nil {
		return "", err
	}
	return agentdevicekey.SignCompactES256(s, nodeevidence.NodeProofTyp, payload)
}
