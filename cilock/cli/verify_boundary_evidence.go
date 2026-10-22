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
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/gitoid"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/options"
)

const maxBoundaryEnvelope = 4 << 20

// boundaryEvidence is one receipt and one registration, each read once.
type boundaryEvidence struct {
	receipt       nodeevidence.ReceiptFacts
	registration  nodeevidence.RegistrationFacts
	receiptGitoid string
	regGitoid     string
}

func loadBoundaryEvidence(ctx context.Context, vo options.VerifyOptions, anchor []*x509.Certificate, tsv []timestamp.TimestampVerifier) (*boundaryEvidence, error) {
	if vo.BoundaryReceiptPath == "" && vo.NodeRegistrationPath == "" {
		return nil, nil
	}
	if vo.BoundaryReceiptPath == "" || vo.NodeRegistrationPath == "" {
		return nil, errors.New("--boundary-receipt and --node-registration must be given together")
	}
	renv, rgid, err := readEnvelopeOnce(vo.BoundaryReceiptPath)
	if err != nil {
		return nil, fmt.Errorf("--boundary-receipt: %w", err)
	}
	genv, ggid, err := readEnvelopeOnce(vo.NodeRegistrationPath)
	if err != nil {
		return nil, fmt.Errorf("--node-registration: %w", err)
	}
	return &boundaryEvidence{
		// The receipt's gitoid is of the bytes just read (B7e), bare hex as a
		// collection's launch-receipt subject carries it.
		receipt: nodeevidence.ReceiptFacts{Envelope: renv, TimestampedAt: signatureTime(ctx, renv, tsv),
			Gitoid: strings.TrimPrefix(rgid, "gitoid:blob:sha256:")},
		registration:  registrationFacts(genv, anchor, vo.PlatformSigner, tsv),
		receiptGitoid: rgid,
		regGitoid:     ggid,
	}, nil
}

// readEnvelopeOnce reads path once, names the bytes by their gitoid, and
// decodes the envelope from those same bytes.
func readEnvelopeOnce(path string) (dsse.Envelope, string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: path is an operator flag
	if err != nil {
		return dsse.Envelope{}, "", err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxBoundaryEnvelope+1))
	if err != nil {
		return dsse.Envelope{}, "", err
	}
	if len(raw) > maxBoundaryEnvelope {
		return dsse.Envelope{}, "", fmt.Errorf("larger than %d bytes", maxBoundaryEnvelope)
	}
	return decodeWithGitoid(raw)
}

func decodeWithGitoid(raw []byte) (dsse.Envelope, string, error) {
	gid, err := gitoid.New(bytes.NewReader(raw), gitoid.WithSha256(), gitoid.WithContentLength(int64(len(raw))))
	if err != nil {
		return dsse.Envelope{}, "", err
	}
	var env dsse.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return dsse.Envelope{}, "", fmt.Errorf("decode envelope: %w", err)
	}
	return env, gid.URI(), nil
}

// signatureTime is the earliest TSA time over the envelope's one signature;
// zero when it has more or fewer than one, or no token verifies. The token is
// bound to the signature bytes; B1 binds those bytes to the node key.
func signatureTime(ctx context.Context, env dsse.Envelope, tsv []timestamp.TimestampVerifier) time.Time {
	if len(env.Signatures) != 1 {
		return time.Time{}
	}
	sig := env.Signatures[0]
	var times []time.Time
	for _, ts := range sig.Timestamps {
		for _, v := range tsv {
			if t, err := v.Verify(ctx, bytes.NewReader(ts.Data), bytes.NewReader(sig.Signature)); err == nil {
				times = append(times, t)
			}
		}
	}
	return earliest(times)
}

// registrationFacts verifies the registration under the platform anchor and
// requires the platform signer identity published with it: every agent leaf
// also chains to that anchor, so the anchor alone would let an agent register
// its own node (plan B2, red team H1). No published identity, no credit.
// Revocation is not knowable offline.
func registrationFacts(env dsse.Envelope, anchor []*x509.Certificate, signer platformconfig.PlatformSigner, tsv []timestamp.TimestampVerifier) nodeevidence.RegistrationFacts {
	f := nodeevidence.RegistrationFacts{Revocation: nodeevidence.RevocationUnknown}
	if len(anchor) == 0 {
		return f
	}
	checked, err := env.Verify(dsse.VerifyWithRoots(anchor...), dsse.VerifyWithTimestampVerifiers(tsv...))
	if err != nil {
		return f
	}
	for _, c := range checked {
		if x, ok := c.Verifier.(*cryptoutil.X509Verifier); ok && c.Error == nil && isPlatformSigner(x.Certificate(), signer) {
			f.SignerChainsToAnchor = true
			f.TimestampedAt = earliest(c.VerifiedTimestamps)
		}
	}
	if !f.SignerChainsToAnchor {
		return f
	}
	var st intoto.Statement
	if env.PayloadType != intoto.PayloadType || json.Unmarshal(env.Payload, &st) != nil || st.PredicateType != nodeevidence.RegistrationPredicateType {
		return f
	}
	subj := map[string]string{}
	for _, s := range st.Subject {
		if _, dup := subj[s.Name]; dup {
			return f
		}
		subj[s.Name] = s.Digest["sha256"]
	}
	if json.Unmarshal(st.Predicate, &f.Predicate) == nil {
		f.Subjects = subj
	}
	return f
}

func isPlatformSigner(c *x509.Certificate, want platformconfig.PlatformSigner) bool {
	return c != nil && want.SAN != "" && want.Issuer != "" && len(c.URIs) == 0 && len(c.DNSNames) == 0 &&
		len(c.EmailAddresses) == 1 && c.EmailAddresses[0] == want.SAN &&
		standards.LeafFromCertificate(c).Issuer == want.Issuer
}

func earliest(ts []time.Time) time.Time {
	var e time.Time
	for _, t := range ts {
		if e.IsZero() || t.Before(e) {
			e = t
		}
	}
	return e.UTC()
}
