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

// Package workspacenode is cilockd's node role on a Pushgate compute
// workspace (docs/design/planned/pushgate-compute/c6f.md): it long-polls the
// platform for grants with its registered TPM node key, punches toward each
// grant's agent, and serves the workspace link on the punched socket.
package workspacenode

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
	"github.com/aflock-ai/rookery/cilock/internal/canonicaljson"
)

const (
	// PollPath is the platform's grant long-poll (c6d.md, C6D-D3).
	PollPath = "/api/compute/grant/poll"
	// JWKSPath is the key set grants verify under.
	JWKSPath = "/api/compute/grant/jwks"
	// PollTyp is the poll proof's one typ; every other node door's differs.
	PollTyp = "compute-grant-poll+jwt"

	maxAnswer = 64 << 10
	// pollTimeout bounds one call: the platform holds a poll at most 25 s.
	pollTimeout = 40 * time.Second
)

// ErrRefused is a 401 or 403: the platform will not hand this node grants
// (not registered, approval not on this instance, tenant not entitled).
// Asking again at once cannot change it.
var ErrRefused = errors.New("workspacenode: the platform refused the poll")

// RetryAfter is a 429 or 503 the platform answered with a wait.
type RetryAfter struct{ Wait time.Duration }

func (r *RetryAfter) Error() string {
	return fmt.Sprintf("workspacenode: the platform asked to poll again in %s", r.Wait)
}

// Poller asks for grants for one workspace as one registered node.
type Poller struct {
	PlatformURL string        // https base the node registered with, no trailing slash
	TenantID    string        // the node registration's tenant
	WorkspaceID string        // this instance's pushgate:workspace tag
	NodeKey     crypto.Signer // the registered TPM node key; it signs the proof and nothing else here
	HTTP        *http.Client  // default: pollTimeout, no redirects
	Now         func() time.Time
}

func (p Poller) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

func (p Poller) client() *http.Client {
	if p.HTTP != nil {
		return p.HTTP
	}
	// A redirect is answered as the 3xx it is: no request follows it, and its
	// Location (which may carry a signed query) never reaches an error.
	return &http.Client{Timeout: pollTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// KeySHA256 is the lowercase hex SHA-256 of the node key's DER SPKI, the
// registration's key_sha256.
func KeySHA256(k crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// Poll sends one long-poll naming endpoint, the link socket's reflected
// public address, and linkDigest, the link key the grant must name. It
// returns the grant token, or ok false when no request arrived (204).
func (p Poller) Poll(ctx context.Context, endpoint netip.AddrPort, linkDigest string) (token string, ok bool, err error) {
	key, err := KeySHA256(p.NodeKey.Public())
	if err != nil {
		return "", false, err
	}
	jti := make([]byte, 18)
	if _, err = rand.Read(jti); err != nil {
		return "", false, err
	}
	claims, err := json.Marshal(map[string]any{"htm": http.MethodPost, "htu": p.PlatformURL + PollPath, "iat": p.now().Unix(),
		"jti": base64.RawURLEncoding.EncodeToString(jti), "tenant_id": p.TenantID, "key_sha256": key,
		"workspace_id": p.WorkspaceID, "node_endpoint": endpoint.String(), "link_key_digest": linkDigest})
	if err != nil {
		return "", false, err
	}
	proof, err := agentdevicekey.SignCompactNode(p.NodeKey, PollTyp, claims)
	if err != nil {
		return "", false, fmt.Errorf("workspacenode: signing the poll with the node key: %w", err)
	}
	body, err := json.Marshal(map[string]string{"tenant_id": p.TenantID, "key_sha256": key, "proof": proof})
	if err != nil {
		return "", false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.PlatformURL+PollPath, bytes.NewReader(body))
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client().Do(req)
	if err != nil {
		return "", false, transportErr(PollPath, err)
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort cleanup
	// A wait is taken from the status and header alone, so a body this node
	// will not read never shortens it.
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		return "", false, &RetryAfter{Wait: retryAfter(resp.Header.Get("Retry-After"))}
	}
	// A refusal is the status; its body's code is only a detail, so a body
	// this node will not read never hides it.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		raw, _ := readCapped(resp) //nolint:errcheck // the code is optional
		return "", false, fmt.Errorf("%w: HTTP %d %s", ErrRefused, resp.StatusCode, errorCode(raw))
	}
	raw, err := readCapped(resp)
	if err != nil {
		return "", false, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		token, err = grantToken(raw)
		return token, err == nil, err
	case http.StatusNoContent:
		return "", false, nil
	}
	return "", false, fmt.Errorf("workspacenode: the poll answered HTTP %d %s", resp.StatusCode, errorCode(raw))
}

// transportErr names a request that did not complete without quoting the
// transport's own text: a url.Error can carry a redirect's Location (a parse
// error quotes it whole, signed query included). Only whether it timed out
// and whether ctx ended survive.
func transportErr(path string, err error) error {
	for _, c := range []error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, c) {
			return fmt.Errorf("workspacenode: %s: %w", path, c)
		}
	}
	var ne interface{ Timeout() bool }
	return fmt.Errorf("workspacenode: %s did not complete (timeout %v)", path, errors.As(err, &ne) && ne.Timeout())
}

// readCapped reads a platform answer of at most maxAnswer bytes.
func readCapped(resp *http.Response) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("workspacenode: reading %s: %w", resp.Request.URL.Path, err)
	case len(raw) > maxAnswer:
		return nil, fmt.Errorf("workspacenode: %s answered over %d bytes", resp.Request.URL.Path, maxAnswer)
	}
	return raw, nil
}

// grantToken reads a 200 answer strictly: exactly token, grant_id and
// expires_at, nothing trailing. The token is verified later, by the node.
func grantToken(raw []byte) (string, error) {
	var a struct {
		Token     string `json:"token"`
		GrantID   string `json:"grant_id"`
		ExpiresAt string `json:"expires_at"`
	}
	// Decoder errors quote the answer's own bytes, so none reaches a log.
	malformed := errors.New("workspacenode: the poll answer is not exactly a token, grant_id and expires_at")
	// encoding/json matches keys case-insensitively and lets a repeated key
	// win, so the exact spelling and uniqueness are checked first.
	var keys map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	if canonicaljson.RejectDuplicateKeys(raw) != nil || dec.Decode(&keys) != nil || len(keys) != 3 ||
		keys["token"] == nil || keys["grant_id"] == nil || keys["expires_at"] == nil {
		return "", malformed
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", malformed
	}
	if json.Unmarshal(raw, &a) != nil {
		return "", malformed
	}
	if _, err := time.Parse(time.RFC3339, a.ExpiresAt); err != nil || a.Token == "" || a.GrantID == "" {
		return "", malformed
	}
	return a.Token, nil
}

// errorCodes are the poll's answers (c6d-2); any other text is not logged.
var errorCodes = map[string]bool{"invalid_request": true, "refused": true, "not_entitled": true, "unavailable": true}

// errorCode is the platform's constant error code, never its free text.
func errorCode(raw []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &e) != nil || !errorCodes[e.Error] {
		return ""
	}
	return e.Error
}

// retryAfter reads delta-seconds, clamped to [1 s, 5 min]; absent or
// unreadable is 5 s, the wait the grant request's own 503 names.
func retryAfter(h string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(h))
	switch {
	case err != nil:
		return 5 * time.Second
	case n < 1:
		return time.Second
	case n > 300:
		return 5 * time.Minute
	}
	return time.Duration(n) * time.Second
}
