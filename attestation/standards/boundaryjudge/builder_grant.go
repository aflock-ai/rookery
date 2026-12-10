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

// VerifyBuilderGrant is G5 of docs/design/planned/cilockd-builder-grant-p2.md with its §6 amendment. env must verify
// under anchor at a time a trusted TSA vouches for, and be a node-builder-grant/v1 statement the strict parser
// accepts, about node: the subject is node's registration gitoid, tenant_id and node_id are node's.
//
// Who signs is part of the check. A grant is signed in the node-builder-grant ceremony by a person: the leaf has
// exactly one email SAN, no URI or DNS SAN, the platform's Fulcio issuer, and is not the platform signer. A
// revocation is signed by the platform signer (IsPlatformSigner). A grant signed by the platform signer, or a
// revocation signed by a person, is refused: neither path produces one. A verified revocation of node's grant returns
// the statement and ErrGrantRevoked. Every other failure is an error and never a grant.
//
// What it does not establish: that the person who signed a grant may grant builders in tenant_id. The platform
// checks that at signing (the ceremony's signer must be an owner or admin, and must be the requester the statement
// names as granted_by), so a grant read from the platform's own fetch carries that check; a grant read from
// anywhere else does not, and no gate may treat it as one until the statement carries evidence of that authority.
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

// signedAsItsKindRequires: env verifies under anchor, and one of its signatures is timestamped by a trusted TSA and
// made by the signer its kind needs (a revocation: the platform signer; a grant: a person).
func signedAsItsKindRequires(env dsse.Envelope, revocation bool, anchor []*x509.Certificate, signer Signer, tsv []timestamp.TimestampVerifier) error {
	checked, err := env.Verify(dsse.VerifyWithRoots(anchor...), dsse.VerifyWithTimestampVerifiers(tsv...))
	if err != nil {
		return fmt.Errorf("builder grant: the envelope does not verify under the platform anchor: %w", err)
	}
	want := grantSigner
	if revocation {
		want = IsPlatformSigner
	}
	for _, c := range checked {
		x, ok := c.Verifier.(*cryptoutil.X509Verifier)
		if ok && c.Error == nil && len(c.VerifiedTimestamps) > 0 && want(x.Certificate(), signer) {
			return nil
		}
	}
	if revocation {
		return errors.New("builder grant: the revocation is not signed by the platform signer at a trusted time")
	}
	return errors.New("builder grant: the grant is not signed by a person's platform certificate at a trusted time")
}

// grantSigner is a person's platform certificate: one email SAN, no URI or DNS SAN, the platform's Fulcio issuer,
// and not the platform signer itself.
func grantSigner(c *x509.Certificate, platform Signer) bool {
	return c != nil && len(c.URIs) == 0 && len(c.DNSNames) == 0 && len(c.EmailAddresses) == 1 &&
		c.EmailAddresses[0] != platform.SAN && standards.LeafFromCertificate(c).Issuer == platform.Issuer
}
