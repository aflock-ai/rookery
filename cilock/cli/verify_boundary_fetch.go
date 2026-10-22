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
	"encoding/json"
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
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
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
			return client.DownloadRawBounded(ctx, gitoid, maxBoundaryEnvelope)
		},
		registration: nodeRegistrationGET(vo.PlatformURL, bearer),
		anchor:       anchor, signer: vo.PlatformSigner, tsv: tsv,
	}
}

// evidence is the boundary evidence for a collection naming receipts, signed
// by a leaf of tenant. Anything it cannot establish is left zero.
func (pb *platformBoundary) evidence(receipts []string, tenant string) *boundaryEvidence {
	if len(receipts) != 1 || !isHex64(receipts[0]) || tenant == "" {
		return &boundaryEvidence{registration: nodeevidence.RegistrationFacts{Revocation: nodeevidence.RevocationUnknown}}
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
	ev := &boundaryEvidence{registration: nodeevidence.RegistrationFacts{Revocation: nodeevidence.RevocationUnknown}}
	raw, err := pb.download(pb.ctx, receipt)
	if err != nil || len(raw) > maxBoundaryEnvelope {
		return ev
	}
	env, gid, err := decodeWithGitoid(raw)
	if err != nil || gid != "gitoid:blob:sha256:"+receipt {
		return ev // bytes that are not the named receipt are not evidence of anything
	}
	ev.receipt = nodeevidence.ReceiptFacts{Envelope: env, TimestampedAt: signatureTime(pb.ctx, env, pb.tsv), Gitoid: receipt}
	ev.receiptGitoid = gid
	// The node key is read from the not-yet-verified receipt only to find
	// its registration; Verify then checks the receipt under that
	// registration's key and its node-key subject against the receipt's.
	nodeKey := statementSubject(env.Payload, nodeevidence.SubjectNodeKey)
	if !isHex64(nodeKey) {
		return ev
	}
	body, status, err := pb.registration(pb.ctx, tenant, nodeKey)
	if err != nil || status != http.StatusOK || len(body) > maxBoundaryEnvelope {
		return ev
	}
	genv, ggid, err := decodeWithGitoid(body)
	if err != nil {
		return ev
	}
	ev.registration = registrationFacts(genv, pb.anchor, pb.signer, pb.tsv)
	ev.registration.Revocation = nodeevidence.RevocationActive // the platform served it as live
	ev.regGitoid = ggid
	return ev
}

// statementSubject is the sha256 digest of the one subject named name in an
// in-toto statement payload; "" if absent or named twice.
func statementSubject(payload []byte, name string) string {
	var st intoto.Statement
	if json.Unmarshal(payload, &st) != nil {
		return ""
	}
	found := ""
	for _, s := range st.Subject {
		if s.Name != name {
			continue
		}
		if found != "" {
			return ""
		}
		found = s.Digest["sha256"]
	}
	return found
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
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
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBoundaryEnvelope+1))
		return body, resp.StatusCode, err
	}
}
