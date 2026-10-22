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
	"crypto/x509"
	"os"
	"regexp"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// ALPS 2 boundary evidence for `cilock verify` (docs/design/planned/
// alps2-linux-v5.md, lane F2). The receipt and the node registration are
// read once from files here (offline vectors and tests); the Archivista
// lookup is F2b-2. The decision itself is nodeevidence.Verify's: this file
// only establishes the facts it is handed, and every fact it cannot
// establish is left zero, which fails the check that reads it.

// boundaryContext is what verify hands the per-collection boundary judgement.
type boundaryContext struct {
	ev *boundaryEvidence
	// gitoids maps a loaded collection's source reference to the gitoid of
	// the exact bytes it was read from.
	gitoids map[string]string
	now     time.Time
	// platform fetches each collection's evidence when no files were given
	// (F2', experimental); nil otherwise.
	platform *platformBoundary
}

// judges reports whether there is boundary evidence to judge with.
func (bc *boundaryContext) judges() bool { return bc != nil && (bc.ev != nil || bc.platform != nil) }

// evidenceFor is the files' evidence, or the platform's for this
// collection's receipt and its leaf's tenant.
func (bc *boundaryContext) evidenceFor(leaf *x509.Certificate, subjects []intoto.Subject) *boundaryEvidence {
	if bc.ev != nil {
		return bc.ev
	}
	return bc.platform.evidence(launchReceiptSubjects(subjects), leafTenant(leaf))
}

var tenantLeafURI = regexp.MustCompile(`^spiffe://[^/]+/tenant/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/agent/[^/]+$`)

// leafTenant is the tenant the leaf's one SPIFFE URI names; "" otherwise.
func leafTenant(c *x509.Certificate) string {
	if len(c.URIs) != 1 {
		return ""
	}
	m := tenantLeafURI.FindStringSubmatch(c.URIs[0].String())
	if m == nil {
		return ""
	}
	return m[1]
}

// leafSPIFFEID is the leaf's one URI SAN; "" when it has none or several.
func leafSPIFFEID(c *x509.Certificate) string {
	if len(c.URIs) != 1 {
		return ""
	}
	return c.URIs[0].String()
}

// launchReceiptSubjects is the gitoid:sha256 value of every subject named
// launch-receipt.
func launchReceiptSubjects(subjects []intoto.Subject) []string {
	var out []string
	for _, s := range subjects {
		if s.Name == nodeevidence.SubjectLaunchReceipt {
			out = append(out, s.Digest[nodeevidence.LaunchReceiptDigest])
		}
	}
	return out
}

// report judges the boundary for one verified collection signer: its leaf,
// the TSA times over its signature, and the gitoid of its envelope.
//
// subjects are the collection statement's, decoded from its verified
// payload; the launch-receipt ones name the receipt it binds to.
func (bc *boundaryContext) report(x *cryptoutil.X509Verifier, times []time.Time, reference string, subjects []intoto.Subject) *standards.BoundaryReport {
	leaf := x.Certificate()
	spki, _ := nodeevidence.SPKIDigest(leaf.PublicKey)
	ev := bc.evidenceFor(leaf, subjects)
	in := nodeevidence.Inputs{
		Collection: nodeevidence.CollectionFacts{
			LeafSPKISHA256: spki,
			TenantID:       leafTenant(leaf),
			TimestampedAt:  earliest(times),
			LeafNotBefore:  leaf.NotBefore.UTC(),
			LeafNotAfter:   leaf.NotAfter.UTC(),
			LeafSPIFFEID:   leafSPIFFEID(leaf),
			// Every launch-receipt subject, one entry each, so a doubled or
			// malformed one stays visible to B7e.
			LaunchReceiptSubjects: launchReceiptSubjects(subjects),
		},
		Receipt:      ev.receipt,
		Registration: ev.registration,
	}
	p := nodeevidence.Policy{
		PublishedTemplates: nodeunit.PublishedTemplates(),
		AcceptedEKTrust:    []string{"manufacturer-chain", "tenant-ekpub-allowlist"},
		AllowedDropinKeys:  nodeevidence.DefaultAllowedDropinKeys,
		Now:                bc.now,
	}
	r := nodeevidence.Verify(in, p)
	comparand := ""
	if ek := ev.registration.Predicate.EK; ek != nil {
		comparand = ek.Comparand
	}
	rep := &standards.BoundaryReport{
		Credited:     r.Credited,
		EKTrust:      r.EKTrust,
		EKComparand:  comparand,
		Collection:   standards.BoundaryRef{Gitoid: bc.collectionGitoid(reference), LeafSPKISHA256: spki},
		Receipt:      standards.BoundaryRef{Gitoid: ev.receiptGitoid},
		Registration: standards.BoundaryRef{Gitoid: ev.regGitoid},
	}
	if ev.registration.Revocation == nodeevidence.RevocationUnknown {
		rep.Notes = append(rep.Notes, "revocation_unchecked_offline")
	}
	for _, fl := range r.Failed {
		rep.Failed = append(rep.Failed, standards.BoundaryFailure{Check: string(fl.Check), Reason: fl.Reason})
	}
	return rep
}

// collectionGitoid names a collection only by the bytes this verify hashed:
// the gitoid recorded when its file was read. A reference is a name, never
// a digest, even when it looks like one (a file called <64 hex>, or an
// Archivista gitoid whose bytes were not hashed here), so anything
// unrecorded reports no gitoid.
func (bc *boundaryContext) collectionGitoid(reference string) string {
	return bc.gitoids[reference]
}

// loadEnvelopeWithGitoid is loadEnvelopeFromFile that also names the bytes
// it decoded, so a collection's gitoid is of the bytes that were verified.
func loadEnvelopeWithGitoid(path string) (dsse.Envelope, string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: path is from --attestations CLI flag
	if err != nil {
		return dsse.Envelope{}, "", err
	}
	return decodeWithGitoid(raw)
}
