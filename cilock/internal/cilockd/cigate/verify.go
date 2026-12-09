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

package cigate

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/assurance"
)

// maxPolicyEnvelope bounds what the daemon reads and parses of one policy.
const maxPolicyEnvelope = 4 << 20

// Trust is what a policy signature is checked against: the platform's own CA
// and TSA, as its discovery document publishes them. It is never taken from
// the policy being verified or from anything the agent sent.
type Trust struct {
	Roots         []*x509.Certificate
	Intermediates []*x509.Certificate
	Timestampers  []timestamp.TimestampVerifier
}

// ErrPolicyUnverified is wrapped by every refusal of VerifyPolicy. The text is
// constant plus values the verifier measured: the envelope's own words never
// reach the agent.
var ErrPolicyUnverified = errors.New("the assigned policy could not be verified")

func unverified(why string) error { return fmt.Errorf("%w: %s", ErrPolicyUnverified, why) }

// VerifyPolicy re-applies on the machine that is about to execute a step the
// invariant the platform applies before a policy becomes a release
// (docs/architecture/pushgate-agent-policy-contract.md, "Policy signer
// invariant"): the payload hashes to the digest the assignment names, every
// signature verifies to the platform's CA at a TSA-verified time, and every
// signer is a person, an email SAN with no agent or node SPIFFE identity, at
// authenticator assurance AAL2 or better. A release this cannot verify is not
// a gate; it never falls back to unsigned bytes.
func VerifyPolicy(raw []byte, wantDigest string, tr Trust) (policy.Policy, error) {
	if len(raw) == 0 || len(raw) > maxPolicyEnvelope {
		return policy.Policy{}, unverified("the envelope is empty or too large")
	}
	if len(tr.Roots) == 0 || len(tr.Timestampers) == 0 {
		return policy.Policy{}, unverified("the platform's CA or timestamp authority is not known")
	}
	var env dsse.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return policy.Policy{}, unverified("the envelope is not a DSSE envelope")
	}
	sum := sha256.Sum256(env.Payload)
	want := strings.TrimPrefix(strings.ToLower(wantDigest), "sha256:")
	if len(want) != sha256.Size*2 || hex.EncodeToString(sum[:]) != want {
		return policy.Policy{}, unverified("the payload does not hash to the digest the assignment names")
	}
	if len(env.Signatures) == 0 {
		return policy.Policy{}, unverified("the envelope carries no signature")
	}
	checked, err := env.Verify(dsse.VerifyWithRoots(tr.Roots...), dsse.VerifyWithIntermediates(tr.Intermediates...), dsse.VerifyWithTimestampVerifiers(tr.Timestampers...))
	if err != nil {
		return policy.Policy{}, unverified("a signature does not verify to the platform's CA at a trusted time")
	}
	if err := everySignerIsAPerson(checked, len(env.Signatures)); err != nil {
		return policy.Policy{}, err
	}
	pol, err := policy.DecodePolicyEnvelope(env.PayloadType, env.Payload)
	if err != nil {
		return policy.Policy{}, unverified("the signed bytes are not a policy this build reads")
	}
	if pol.Expires.IsZero() || time.Now().After(pol.Expires.Time) {
		return policy.Policy{}, unverified("the policy has expired or carries no expiry")
	}
	return pol, nil
}

// everySignerIsAPerson holds every signature on the envelope to the release
// invariant. Verify may return entries whose own signature failed when others
// met its threshold, so each entry is judged and a release is only as good as
// its weakest signature.
func everySignerIsAPerson(checked []dsse.CheckedVerifier, signatures int) error {
	if len(checked) != signatures {
		return unverified("not every signature on the envelope verified")
	}
	for _, c := range checked {
		if c.Error != nil {
			return unverified("not every signature on the envelope verified")
		}
		xv, ok := c.Verifier.(*cryptoutil.X509Verifier)
		if !ok {
			return unverified("a signature is not under a platform certificate")
		}
		if err := personSigner(xv.Certificate()); err != nil {
			return err
		}
	}
	return nil
}

// personSigner holds a leaf that already chains to the platform CA to the
// release invariant: humans sign policies. An agent or node SPIFFE identity,
// no email, or a level below AAL2 (or none recorded) is refused. Any
// spiffe:// URI SAN refuses, not only the agent shape: a person's leaf has
// none, and a shape this build does not recognise is not a person.
func personSigner(leaf *x509.Certificate) error {
	if leaf == nil {
		return unverified("a signature carries no certificate")
	}
	for _, u := range leaf.URIs {
		if strings.EqualFold(u.Scheme, "spiffe") {
			return unverified("the policy was signed by a workload identity; humans sign policies")
		}
	}
	if len(leaf.EmailAddresses) == 0 {
		return unverified("the signing certificate names no person (no email)")
	}
	acr, present, err := assurance.FromLeaf(leaf)
	if err != nil || !present {
		return unverified("the signing certificate records no authenticator assurance level")
	}
	switch assurance.ShortAAL(acr) {
	case "aal2", "aal3":
		return nil
	}
	return unverified("the policy signer authenticated below AAL2")
}
