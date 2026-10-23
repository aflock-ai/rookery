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
	"os"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/standards/boundaryjudge"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/options"
)

const maxBoundaryEnvelope = boundaryjudge.MaxEnvelope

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
	return boundaryjudge.DecodeWithGitoid(raw)
}

// signatureTime is the earliest TSA time over the envelope's one signature
// (boundaryjudge.SignatureTime).
func signatureTime(ctx context.Context, env dsse.Envelope, tsv []timestamp.TimestampVerifier) time.Time {
	return boundaryjudge.SignatureTime(ctx, env, tsv)
}

// registrationFacts is boundaryjudge.RegistrationFacts under the platform
// signer identity the trust bundle published.
func registrationFacts(env dsse.Envelope, anchor []*x509.Certificate, signer platformconfig.PlatformSigner, tsv []timestamp.TimestampVerifier) nodeevidence.RegistrationFacts {
	return boundaryjudge.RegistrationFacts(env, anchor, boundaryjudge.Signer{SAN: signer.SAN, Issuer: signer.Issuer}, tsv)
}
