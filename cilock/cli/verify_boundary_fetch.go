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

package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/standards/boundaryjudge"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/options"
)

// F2' (docs/design/planned/alps2-node-signer.md section 10): with no
// --boundary-receipt, a node-signed collection's boundary evidence comes from
// the platform. The receipt is fetched from Archivista by the gitoid the
// collection's launch-receipt subject names, and is used only if its bytes
// hash to that gitoid. The node registration is the live one the platform
// serves for the receipt's node key in the collection's tenant (GET
// /api/node/registration); only a 200 makes it active. A network error, a
// 5xx and a 404 all leave it unknown, which Verify never credits.
// Experimental: CILOCK_EXPERIMENTAL_NODE=1 only.

// platformBoundary is the per-verify fetcher and its cache, one entry per
// receipt and tenant.
type platformBoundary struct {
	ctx          context.Context
	download     func(ctx context.Context, gitoid string) ([]byte, error)
	registration func(ctx context.Context, tenantID, keySHA256 string) ([]byte, int, error)
	anchor       []*x509.Certificate
	signer       platformconfig.PlatformSigner
	tsv          []timestamp.TimestampVerifier

	mu    sync.Mutex
	cache map[string]*boundaryEvidence
}

// platformBoundaryFor is the fetcher for a verify with Archivista and a
// platform, behind the experimental node gate; nil otherwise.
func platformBoundaryFor(ctx context.Context, vo options.VerifyOptions, client *archivista.Client, anchor []*x509.Certificate, tsv []timestamp.TimestampVerifier) *platformBoundary {
	if os.Getenv("CILOCK_EXPERIMENTAL_NODE") != "1" || client == nil || vo.PlatformURL == "" {
		return nil
	}
	bearer := ""
	if r, err := auth.Resolve(vo.PlatformURL, auth.ForBearer); err == nil && r != nil {
		bearer = r.Token
	}
	return &platformBoundary{
		ctx: ctx,
		download: func(ctx context.Context, gitoid string) ([]byte, error) {
			return client.DownloadRawBounded(ctx, gitoid, boundaryjudge.MaxEnvelope)
		},
		registration: nodeRegistrationGET(vo.PlatformURL, bearer),
		anchor:       anchor, signer: vo.PlatformSigner, tsv: tsv,
	}
}

// evidence is the boundary evidence for a collection naming receipts, signed
// by a leaf of tenant. Anything it cannot establish is left zero.
func (pb *platformBoundary) evidence(receipts []string, tenant string) *boundaryEvidence {
	if len(receipts) != 1 || !boundaryjudge.IsHex64(receipts[0]) || tenant == "" {
		return fromShared(boundaryjudge.NoEvidence())
	}
	key := receipts[0] + "/" + tenant
	pb.mu.Lock()
	defer pb.mu.Unlock()
	if ev, ok := pb.cache[key]; ok {
		return ev
	}
	ev := pb.fetch(receipts[0], tenant)
	if pb.cache == nil {
		pb.cache = map[string]*boundaryEvidence{}
	}
	pb.cache[key] = ev
	return ev
}

func (pb *platformBoundary) fetch(receipt, tenant string) *boundaryEvidence {
	// A failed read is no evidence here, as before: verify credits nothing it
	// could not read. The platform page reports the error instead.
	ev, _ := boundaryjudge.Fetch(pb.ctx, []string{receipt}, tenant, pb, pb.anchor,
		boundaryjudge.Signer{SAN: pb.signer.SAN, Issuer: pb.signer.Issuer}, pb.tsv)
	return fromShared(ev)
}

// Receipt reads the receipt from Archivista, which the caller's session
// scopes to its tenant.
func (pb *platformBoundary) Receipt(ctx context.Context, _, gitoid string) ([]byte, bool, error) {
	raw, err := pb.download(ctx, gitoid)
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

// LiveRegistration is GET /api/node/registration: a 200 is served as live,
// a 404 is none live, anything else is a read that failed.
func (pb *platformBoundary) LiveRegistration(ctx context.Context, tenant, nodeKey string) ([]byte, bool, error) {
	body, status, err := pb.registration(ctx, tenant, nodeKey)
	switch {
	case err != nil:
		return nil, false, err
	case status == http.StatusOK:
		return body, true, nil
	case status == http.StatusNotFound:
		return nil, false, nil
	default:
		return nil, false, fmt.Errorf("node registration: status %d", status)
	}
}

func fromShared(e boundaryjudge.Evidence) *boundaryEvidence {
	return &boundaryEvidence{receipt: e.Receipt, registration: e.Registration, receiptGitoid: e.ReceiptGitoid, regGitoid: e.RegistrationGitoid}
}

// nodeRegistrationGET is the platform's live-registration read, as the
// caller's own session: the platform decides which tenants that session may
// read, so naming another tenant answers like an unregistered key.
func nodeRegistrationGET(platformURL, bearer string) func(ctx context.Context, tenantID, keySHA256 string) ([]byte, int, error) {
	hc := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(ctx context.Context, tenantID, keySHA256 string) ([]byte, int, error) {
		if bearer == "" {
			return nil, 0, errors.New("no platform session to read the node registration with")
		}
		u := strings.TrimRight(platformURL, "/") + "/api/node/registration?" + url.Values{"tenant_id": {tenantID}, "key_sha256": {keySHA256}}.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := hc.Do(req)
		if err != nil {
			return nil, 0, fmt.Errorf("node registration: %w", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(resp.Body, boundaryjudge.MaxEnvelope+1))
		return body, resp.StatusCode, err
	}
}
