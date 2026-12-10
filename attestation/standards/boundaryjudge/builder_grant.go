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
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
)

// GrantNode is the node a builder grant must be about: its own registration gitoid (gitoid:blob:sha256:<hex>), its
// tenant and its node SPIFFE ID. Nothing a runner sends can name them.
type GrantNode struct {
	RegistrationGitoid string
	TenantID           string
	NodeID             string
}

// ErrGrantRevoked is a verified revocation of the node's grant: the node holds no grant.
var ErrGrantRevoked = errors.New("the builder grant is revoked")

// VerifyBuilderGrant is G5 of docs/design/planned/cilockd-builder-grant-p2.md with its §6 and §7 amendments. env
// must verify under anchor at a time a trusted TSA vouches for, and be a node-builder-grant/v1 statement the strict
// parser accepts, about node: the subject is node's registration gitoid, tenant_id and node_id are node's.
//
// Who signs is part of the check. A grant carries two signatures in one envelope (§7.2, G8), each timestamped by a
// trusted TSA: a person's, made in the node-builder-grant ceremony (the leaf has exactly one email SAN, no URI or DNS
// SAN, the platform's Fulcio issuer, and is not the platform signer), and the platform signer's countersignature
// (IsPlatformSigner). The platform countersigns only after it checked that the person was an owner or admin of
// tenant_id at signing and is the granted_by the statement names, so a grant that verifies here carries that check
// wherever it was read from. The authority is the platform's signature: the person's signature is evidence that a
// ceremony ran, and nothing binds its certificate to granted_by inside the statement (the predicate names a user id,
// the leaf an email), so no caller may credit the grant to the person the certificate names. A revocation is signed
// by the platform signer. A grant missing either signature, or a
// revocation signed only by a person, is refused: neither path produces one. A verified revocation of node's grant
// returns the statement and ErrGrantRevoked. Every other failure is an error and never a grant.
func VerifyBuilderGrant(env dsse.Envelope, anchor []*x509.Certificate, signer Signer, tsv []timestamp.TimestampVerifier, node GrantNode) (nodeevidence.NodeBuilderGrantStatement, error) {
	var none nodeevidence.NodeBuilderGrantStatement
	if len(anchor) == 0 || len(tsv) == 0 || signer.SAN == "" || signer.Issuer == "" {
		return none, errors.New("builder grant: no platform anchor, timestamp authority or signer identity to verify it with")
	}
	if env.PayloadType != intoto.PayloadType {
		return none, fmt.Errorf("builder grant: payload type %q is not an in-toto statement", env.PayloadType)
	}
	st, err := nodeevidence.ParseNodeBuilderGrantStatement(env.Payload)
	if err != nil {
		return none, fmt.Errorf("builder grant: %w", err)
	}
	if err = signedAsItsKindRequires(env, st.Revoked(), anchor, signer, tsv); err != nil {
		return none, err
	}
	switch {
	case st.RegistrationGitoid != node.RegistrationGitoid:
		return none, errors.New("builder grant: it is about another registration")
	case st.Predicate.TenantID != node.TenantID || st.Predicate.NodeID != node.NodeID:
		return none, errors.New("builder grant: it names another tenant or node")
	case st.Revoked():
		return st, ErrGrantRevoked
	}
	return st, nil
}

// signedAsItsKindRequires: env verifies under anchor, and it carries, each verified and timestamped by a trusted TSA,
// the signatures its kind needs (a revocation: the platform signer's; a grant: a person's and the platform signer's).
func signedAsItsKindRequires(env dsse.Envelope, revocation bool, anchor []*x509.Certificate, signer Signer, tsv []timestamp.TimestampVerifier) error {
	checked, err := env.Verify(dsse.VerifyWithRoots(anchor...), dsse.VerifyWithTimestampVerifiers(tsv...))
	if err != nil {
		return fmt.Errorf("builder grant: the envelope does not verify under the platform anchor: %w", err)
	}
	var person, platform bool
	for _, c := range checked {
		x, ok := c.Verifier.(*cryptoutil.X509Verifier)
		if !ok || c.Error != nil || len(c.VerifiedTimestamps) == 0 {
			continue
		}
		person = person || grantSigner(x.Certificate(), signer)
		platform = platform || IsPlatformSigner(x.Certificate(), signer)
	}
	switch {
	case revocation && !platform:
		return errors.New("builder grant: the revocation is not signed by the platform signer at a trusted time")
	case revocation:
		return nil
	case !person:
		return errors.New("builder grant: the grant is not signed by a person's platform certificate at a trusted time")
	case !platform:
		return errors.New("builder grant: the grant is not countersigned by the platform signer at a trusted time")
	}
	return nil
}

// grantSigner is a person's platform certificate: one email SAN, no URI or DNS SAN, the platform's Fulcio issuer,
// and not the platform signer itself.
func grantSigner(c *x509.Certificate, platform Signer) bool {
	return c != nil && len(c.URIs) == 0 && len(c.DNSNames) == 0 && len(c.EmailAddresses) == 1 &&
		c.EmailAddresses[0] != platform.SAN && standards.LeafFromCertificate(c).Issuer == platform.Issuer
}
