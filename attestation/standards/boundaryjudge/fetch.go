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

package boundaryjudge

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/attestation/timestamp"
)

// Source reads a collection's boundary evidence in one tenant. found false
// with a nil error is "verified absent"; an error is "could not read", which
// a caller must never show as either credit or absence.
type Source interface {
	// Receipt is the stored envelope named by gitoid (bare hex), exactly as
	// stored.
	Receipt(ctx context.Context, tenant, gitoid string) (raw []byte, found bool, err error)
	// LiveRegistration is the registration served as live for nodeKey:
	// activated, unrevoked, in date. A revoked one is not found.
	LiveRegistration(ctx context.Context, tenant, nodeKey string) (raw []byte, found bool, err error)
}

// Fetch is the join both verifiers make: the one receipt the collection's
// launch-receipt subject names, re-hashed, then the live registration for
// that receipt's node key, both in the collection leaf's tenant. Anything
// absent leaves its facts zero, which fails the checks that read them.
func Fetch(ctx context.Context, receipts []string, tenant string, src Source, anchor []*x509.Certificate, signer Signer, tsv []timestamp.TimestampVerifier) (Evidence, error) {
	if len(receipts) != 1 || !IsHex64(receipts[0]) || tenant == "" {
		return NoEvidence(), nil
	}
	raw, found, err := src.Receipt(ctx, tenant, receipts[0])
	if err != nil || !found {
		return NoEvidence(), err
	}
	ev, nodeKey := Receipt(ctx, receipts[0], raw, tsv)
	if nodeKey == "" {
		return ev, nil
	}
	body, found, err := src.LiveRegistration(ctx, tenant, nodeKey)
	if err != nil || !found {
		return ev, err
	}
	LiveRegistration(&ev, body, anchor, signer, tsv)
	return ev, nil
}

// Judgement is the ALPS level a collection signature reaches and the
// boundary report behind it.
type Judgement struct {
	Level    standards.ALPSLevel
	Boundary *standards.BoundaryReport
}

// ErrUnverified: no signature on the collection verifies under the anchor,
// so there is no signer to judge.
var ErrUnverified = errors.New("no collection signature verifies under the platform anchor")

// JudgeCollection judges a stored collection envelope the way `cilock verify`
// judges a passed one: every x509 signature that verifies under anchor is
// observed with its own TSA times and boundary report, and the highest ALPS
// level wins. raw must be the stored bytes; its gitoid names the collection
// in the report. MaxEnvelope bounds the receipt and registration only: a
// collection carries its material and is routinely larger, so the caller
// bounds it. A failed evidence read is returned as an error, never
// judged.
func JudgeCollection(ctx context.Context, raw []byte, src Source, anchor []*x509.Certificate, signer Signer, tsv []timestamp.TimestampVerifier, now time.Time) (Judgement, error) {
	if len(anchor) == 0 {
		return Judgement{}, ErrUnverified
	}
	env, gid, err := DecodeWithGitoid(raw)
	if err != nil {
		return Judgement{}, ErrUnverified
	}
	checked, err := env.Verify(dsse.VerifyWithRoots(anchor...), dsse.VerifyWithTimestampVerifiers(tsv...))
	if err != nil {
		return Judgement{}, ErrUnverified
	}
	var st intoto.Statement
	if json.Unmarshal(env.Payload, &st) != nil {
		return Judgement{}, ErrUnverified
	}
	var best *Judgement
	for _, c := range checked {
		x, ok := c.Verifier.(*cryptoutil.X509Verifier)
		if !ok || c.Error != nil {
			continue
		}
		leaf := x.Certificate()
		ev, err := Fetch(ctx, LaunchReceiptSubjects(st.Subject), LeafTenant(leaf), src, anchor, signer, tsv)
		if err != nil {
			return Judgement{}, err
		}
		rep := Report(Collection{Leaf: leaf, Times: c.VerifiedTimestamps, Gitoid: gid, Subjects: st.Subject}, ev, now)
		var o standards.Observations
		Observe(&o, x, c.VerifiedTimestamps, anchor, rep)
		j := Judgement{Level: standards.DeriveALPS(o.ALPSEvidence()), Boundary: rep}
		if best == nil || j.Level > best.Level {
			best = &j
		}
	}
	if best == nil {
		return Judgement{}, ErrUnverified
	}
	return *best, nil
}
