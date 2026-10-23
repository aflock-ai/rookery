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
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/attestation/standards/boundaryjudge"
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

// leafTenant is the tenant the leaf's one SPIFFE URI names; "" otherwise.
func leafTenant(c *x509.Certificate) string { return boundaryjudge.LeafTenant(c) }

// launchReceiptSubjects is the gitoid:sha256 value of every subject named
// launch-receipt.
func launchReceiptSubjects(subjects []intoto.Subject) []string {
	return boundaryjudge.LaunchReceiptSubjects(subjects)
}

// report judges the boundary for one verified collection signer: its leaf,
// the TSA times over its signature, and the gitoid of its envelope. The
// judgement is boundaryjudge's, the one the platform's attestation page
// calls too, so the two cannot derive different levels.
//
// subjects are the collection statement's, decoded from its verified
// payload; the launch-receipt ones name the receipt it binds to.
func (bc *boundaryContext) report(x *cryptoutil.X509Verifier, times []time.Time, reference string, subjects []intoto.Subject) *standards.BoundaryReport {
	leaf := x.Certificate()
	ev := bc.evidenceFor(leaf, subjects)
	return boundaryjudge.Report(boundaryjudge.Collection{
		Leaf: leaf, Times: times, Gitoid: bc.collectionGitoid(reference), Subjects: subjects,
	}, ev.shared(), bc.now)
}

// shared is the evidence as boundaryjudge reads it.
func (ev *boundaryEvidence) shared() boundaryjudge.Evidence {
	return boundaryjudge.Evidence{
		Receipt: ev.receipt, Registration: ev.registration,
		ReceiptGitoid: ev.receiptGitoid, RegistrationGitoid: ev.regGitoid,
	}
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
	return boundaryjudge.DecodeWithGitoid(raw)
}
