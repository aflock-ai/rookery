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

package nodereceipt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

const (
	gitoidPrefix     = "gitoid:blob:sha256:"
	maxResponseBytes = 64 << 10
)

// GitoidHex is the bare hex of a Gitoid URI, the form a statement's
// gitoid:sha256 digest carries.
func GitoidHex(uri string) string { return strings.TrimPrefix(uri, gitoidPrefix) }

var (
	tenantRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Gitoid is the sha256 git blob object id of b in URI form, the identifier
// Archivista gives the exact bytes it stored: sha256("blob <len>\x00" + b).
func Gitoid(b []byte) string {
	h := sha256.New()
	h.Write(fmt.Appendf(nil, "blob %d\x00", len(b)))
	h.Write(b)
	return gitoidPrefix + hex.EncodeToString(h.Sum(nil))
}

// Upload POSTs the envelope bytes to the platform's boundary endpoint for the
// node's tenant and returns the receipt's gitoid. The platform must answer
// 2xx with nodeevidence.BoundaryResponse naming the gitoid of exactly these
// bytes (bare hex or URI form); any other answer, including a gitoid of some
// other bytes, is a refusal, since the caller's receipt_sha256 and --outfile
// bind to these bytes and a verifier will look the receipt up by its gitoid.
func Upload(ctx context.Context, hc *http.Client, platformURL, tenantID string, envelope []byte) (string, error) {
	endpoint, err := boundaryEndpoint(platformURL, tenantID)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(envelope))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	// Never follow a redirect: a 307/308 replays this body to a target the
	// https check above never saw (an http one included). A 3xx is answered
	// as what it is, a refusal.
	noRedirect := *hc
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := noRedirect.Do(req)
	if err != nil {
		return "", fmt.Errorf("receipt upload: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes {
		return "", fmt.Errorf("receipt upload: reading the answer failed or it is over %d bytes", maxResponseBytes)
	}
	if resp.StatusCode == http.StatusUnauthorized && isNotRegistered(body) {
		return "", fmt.Errorf("%w: the platform no longer takes this node's launch receipts in tenant %s. "+
			"Its registration was revoked or has expired, its TPM approval was revoked, or it is registered in another tenant, "+
			"so the agent was not started. See the node on the Nodes page (Settings, Organization). To bring it back, an owner "+
			"approves its TPM again there and the node account runs cilock node enroll", ErrNodeNotRegistered, tenantID)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("receipt upload: platform answered %d: %s", resp.StatusCode, firstLine(body))
	}
	var out nodeevidence.BoundaryResponse
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil || dec.Decode(new(json.RawMessage)) != io.EOF {
		return "", fmt.Errorf("receipt upload: answer is not a boundary response: %s", firstLine(body))
	}
	want := Gitoid(envelope)
	if out.ReceiptGitoid != want && gitoidPrefix+out.ReceiptGitoid != want {
		return "", fmt.Errorf("receipt upload: platform stored %q, the signed bytes are %s", out.ReceiptGitoid, want)
	}
	return want, nil
}

// ErrNodeNotRegistered is the platform refusing a receipt because it holds no
// live registration for the signing node key in the tenant named. The
// platform answers every such case (revoked, expired, EK approval revoked,
// another tenant) with one code on purpose, so the message names them all.
var ErrNodeNotRegistered = errors.New("node not registered")

// isNotRegistered is exactly one nodeevidence.ErrorResponse whose code is
// ErrNotRegistered, with no unknown field and nothing after it.
func isNotRegistered(body []byte) bool {
	var out nodeevidence.ErrorResponse
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(&out) == nil && dec.Decode(new(json.RawMessage)) == io.EOF && out.Error == nodeevidence.ErrNotRegistered
}

// boundaryEndpoint is the boundary URL for the tenant. The base must be a
// bare https URL (no userinfo, query or fragment) and the tenant a lowercase
// UUID, both checked before anything is sent.
func boundaryEndpoint(platformURL, tenantID string) (string, error) {
	base, err := url.Parse(platformURL)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return "", fmt.Errorf("receipt upload: platform URL %q must be a bare https URL", platformURL)
	}
	if !tenantRE.MatchString(tenantID) {
		return "", fmt.Errorf("receipt upload: tenant id %q is not a lowercase UUID", tenantID)
	}
	endpoint := base.JoinPath(nodeevidence.PathBoundary)
	endpoint.RawQuery = url.Values{"tenant_id": {tenantID}}.Encode()
	return endpoint.String(), nil
}

func firstLine(b []byte) string {
	s, _, _ := strings.Cut(string(b), "\n")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
