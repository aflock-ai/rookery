// Copyright 2022 The Witness Contributors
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

package workflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/timestamp"
)

type runOptions struct {
	stepName           string
	signers            []cryptoutil.Signer
	attestors          []attestation.Attestor
	attestationOpts    []attestation.AttestationContextOption
	timestampers       []timestamp.Timestamper
	additionalSubjects map[string]cryptoutil.DigestSet
	subjectOrder       []string
	insecure           bool
	ignoreErrors       bool
	// maxStatementBytes refuses any statement JSON larger than this before it
	// is signed; zero is unlimited. See RunWithMaxStatementBytes.
	maxStatementBytes int
	// envelopeSigner, when set, signs every statement in place of signers
	// and timestampers. See RunWithEnvelopeSigner.
	envelopeSigner EnvelopeSigner
	// companionSubjects lead every companion statement. See
	// RunWithCompanionSubjects.
	companionSubjects map[string]cryptoutil.DigestSet
	// softenLegs, when set, may demote attestor failures to SoftErrors
	// before the run decides whether it can sign. See RunWithSoftenLegs.
	softenLegs func(*AttestorRunErrors)
}

type RunOption func(ro *runOptions)

// RunWithInsecure will allow attestations to be generated unsigned. If insecure is true, RunResult will not
// contain a signed DSSE envelope
func RunWithInsecure(insecure bool) RunOption {
	return func(ro *runOptions) {
		ro.insecure = insecure
	}
}

// RunWithIgnoreErrors will ignore any errors that occur during the execution of the attestors.
// It is the one deliberate way to sign a partial collection: without it, an
// attestor that failed without recordable evidence makes the run sign nothing
// (PartialRunError). The failed attestors are still named in the collection's
// failedattestors (#10618), so a verifier sees "attempted and failed".
func RunWithIgnoreErrors(ignoreErrors bool) RunOption {
	return func(ro *runOptions) {
		ro.ignoreErrors = ignoreErrors
	}
}

// RunWithSoftenLegs lets the caller demote attestor failures to warnings
// (attestation.SoftError) BEFORE the run decides whether it may sign: the
// function may rewrite the aggregate's legs in place. A leg it softens no
// longer stops signing; the attestor's evidence is still left out of the
// collection and named in failedattestors. `cilock run` softens a failure of
// an attestor auto-detection attached, and of the default git attestor outside
// a repository.
func RunWithSoftenLegs(soften func(*AttestorRunErrors)) RunOption {
	return func(ro *runOptions) {
		ro.softenLegs = soften
	}
}

// RunWithAttestors defines which attestors should be run and added to the resulting AttestationCollection
func RunWithAttestors(attestors []attestation.Attestor) RunOption {
	return func(ro *runOptions) {
		ro.attestors = append(ro.attestors, attestors...)
	}
}

// RunWithAttestationOpts takes in any AttestationContextOptions and forwards them to the context that Run
// creates
func RunWithAttestationOpts(opts ...attestation.AttestationContextOption) RunOption {
	return func(ro *runOptions) {
		ro.attestationOpts = append(ro.attestationOpts, opts...)
	}
}

// RunWithTimestampers will timestamp any signatures created on the DSSE time envelope with the provided
// timestampers
func RunWithTimestampers(ts ...timestamp.Timestamper) RunOption {
	return func(ro *runOptions) {
		ro.timestampers = append(ro.timestampers, ts...)
	}
}

// RunWithSigners configures the signers that will be used to sign the DSSE envelope containing the generated
// attestation collection.
func RunWithSigners(signers ...cryptoutil.Signer) RunOption {
	return func(ro *runOptions) {
		ro.signers = append(ro.signers, signers...)
	}
}

// EnvelopeSigner signs one in-toto statement with a key held outside this
// process and returns the finished envelope. payloadType is
// intoto.PayloadType and statement is exactly the bytes the size check
// measured.
type EnvelopeSigner func(payloadType string, statement []byte) (dsse.Envelope, error)

// RunWithEnvelopeSigner hands every statement's signing to sign instead of
// local signers, for a signer that holds its key and timestamp authority out
// of reach of this process (the ALPS 2 node's sign socket,
// docs/design/planned/alps2-node-signer.md). It is called after the size
// check, with the exact bytes measured. It cannot be combined with
// RunWithSigners, RunWithTimestampers or RunWithInsecure: a run signs either
// here or there, never both.
func RunWithEnvelopeSigner(sign EnvelopeSigner) RunOption {
	return func(ro *runOptions) {
		ro.envelopeSigner = sign
	}
}

// RunWithCompanionSubjects adds subjects to every companion statement
// (attestation.CompanionExporter), sorted ahead of the companion's own. A
// companion otherwise carries only its own subjects; this is for a binding
// every signed statement must name, such as the ALPS 2 node's launch-receipt.
// It never adds the collection's subjects, so a companion stays unreachable
// from a commit-keyed lookup.
func RunWithCompanionSubjects(subjects map[string]cryptoutil.DigestSet) RunOption {
	return func(ro *runOptions) {
		ro.companionSubjects = subjects
	}
}

// companionFraming is a companion statement's subjects and leading names:
// its own subjects alone, or with the companion subjects merged in first.
func (ro runOptions) companionFraming(own map[string]cryptoutil.DigestSet) (map[string]cryptoutil.DigestSet, []string) {
	if len(ro.companionSubjects) == 0 {
		return own, nil
	}
	leading := make([]string, 0, len(ro.companionSubjects))
	for name := range ro.companionSubjects {
		leading = append(leading, name)
	}
	sort.Strings(leading)
	return mergeCollectionSubjects(own, ro.companionSubjects), leading
}

// signStatement is the one place a run signs a statement: through the
// envelope signer when one is set, otherwise dsse.Sign with the run's signers
// and timestampers.
func (ro runOptions) signStatement(payloadType string, statement []byte) (dsse.Envelope, error) {
	if ro.envelopeSigner != nil {
		return ro.envelopeSigner(payloadType, statement)
	}
	return dsse.Sign(payloadType, bytes.NewReader(statement), dsse.SignWithSigners(ro.signers...), dsse.SignWithTimestampers(ro.timestampers...))
}

// RunWithAdditionalSubjects merges user-supplied subjects into the in-toto statement
// generated for the attestation collection. These subjects are additive to whatever
// attestors discover — if a key collides with an attestor-produced subject, the
// user-supplied entry wins. Exported sidecar statements that inherit the
// collection's subject pool carry them too; companion statements do not.
//
// User-supplied subjects are listed before attestor subjects in every statement
// that carries them: in RunWithSubjectOrder's order, then any others sorted.
func RunWithAdditionalSubjects(subjects map[string]cryptoutil.DigestSet) RunOption {
	return func(ro *runOptions) {
		if len(subjects) == 0 {
			return
		}
		if ro.additionalSubjects == nil {
			ro.additionalSubjects = make(map[string]cryptoutil.DigestSet, len(subjects))
		}
		for name, digest := range subjects {
			ro.additionalSubjects[name] = digest
		}
	}
}

// RunWithSubjectOrder sets the order in which user-supplied subjects (see
// RunWithAdditionalSubjects) lead each statement, typically the order the
// operator passed them on the command line. Names that are not user-supplied
// subjects are ignored, so it can never promote an attestor's own subject.
func RunWithSubjectOrder(names []string) RunOption {
	return func(ro *runOptions) {
		ro.subjectOrder = append(ro.subjectOrder, names...)
	}
}

// leadingSubjects is the order user-supplied subjects take at the head of a
// statement: RunWithSubjectOrder's names first, then the remaining
// user-supplied names sorted.
func (ro runOptions) leadingSubjects() []string {
	if len(ro.additionalSubjects) == 0 {
		return nil
	}
	leading := make([]string, 0, len(ro.additionalSubjects))
	placed := make(map[string]bool, len(ro.additionalSubjects))
	for _, name := range ro.subjectOrder {
		if _, ok := ro.additionalSubjects[name]; ok && !placed[name] {
			placed[name] = true
			leading = append(leading, name)
		}
	}
	rest := make([]string, 0, len(ro.additionalSubjects)-len(leading))
	for name := range ro.additionalSubjects {
		if !placed[name] {
			rest = append(rest, name)
		}
	}
	sort.Strings(rest)
	return append(leading, rest...)
}

// AttestorRunErrors is the structured aggregate returned by Run /
// RunWithExports when one or more attestors reported a non-nil error.
//
// Callers (specifically `cilock run`) split the legs into two classes to set
// the process exit code correctly (finding #221):
//
//   - Fatal: the attestor's contract was violated (signer failure, tracing
//     requested on a platform that doesn't support it, output path
//     inaccessible, command exited non-zero). Exit 1.
//   - Soft:  the attestor ran successfully but the project didn't ship the
//     evidence the attestor wraps (sbom: no SBOM file; go-build: no Go
//     binary). Exit 0; surfaced as a Warnings: line, not Errors:.
//
// SoftLegs() and FatalLegs() walk the captured per-attestor errors so the
// CLI doesn't have to re-do the errors.As dispatch itself.
type AttestorRunErrors struct {
	// Legs is the per-attestor error list, in completion order. Each
	// entry already wraps the underlying error with the
	// "attestor X failed: ..." prefix the legacy code path used.
	Legs []AttestorErrorLeg
}

// AttestorErrorLeg pairs an attestor name with the error it returned. The
// Err field still wraps any SoftError or other typed error returned by the
// attestor, so callers can errors.As(leg.Err, &target) freely.
type AttestorErrorLeg struct {
	Attestor string
	Err      error
}

// Error implements error. Preserves the legacy "attestors failed with error
// messages: ..." shape so existing string-matching consumers don't break.
func (e *AttestorRunErrors) Error() string {
	if e == nil || len(e.Legs) == 0 {
		return "attestors failed with error messages"
	}
	parts := make([]string, 0, len(e.Legs)+1)
	parts = append(parts, "attestors failed with error messages")
	for _, leg := range e.Legs {
		parts = append(parts, leg.Err.Error())
	}
	return strings.Join(parts, "\n")
}

// Unwrap returns the slice of per-attestor errors. errors.As / errors.Is
// traverse this slice so callers can interrogate any individual leg.
func (e *AttestorRunErrors) Unwrap() []error {
	if e == nil {
		return nil
	}
	out := make([]error, 0, len(e.Legs))
	for _, leg := range e.Legs {
		out = append(out, leg.Err)
	}
	return out
}

// SoftLegs returns the legs whose error wraps an attestation.SoftError —
// i.e. "attestor ran but had nothing to do" cases. CLI demotes these to
// warnings and keeps the exit code at zero.
func (e *AttestorRunErrors) SoftLegs() []AttestorErrorLeg {
	if e == nil {
		return nil
	}
	var out []AttestorErrorLeg
	for _, leg := range e.Legs {
		if attestation.IsSoftError(leg.Err) {
			out = append(out, leg)
		}
	}
	return out
}

// FatalLegs returns the legs that are NOT SoftErrors — contract violations
// that should propagate to a non-zero process exit code.
func (e *AttestorRunErrors) FatalLegs() []AttestorErrorLeg {
	if e == nil {
		return nil
	}
	var out []AttestorErrorLeg
	for _, leg := range e.Legs {
		if !attestation.IsSoftError(leg.Err) {
			out = append(out, leg)
		}
	}
	return out
}

// HasFatal reports whether any leg is fatal. Convenience over FatalLegs()
// for callers that only need a boolean.
func (e *AttestorRunErrors) HasFatal() bool {
	if e == nil {
		return false
	}
	for _, leg := range e.Legs {
		if !attestation.IsSoftError(leg.Err) {
			return true
		}
	}
	return false
}

// PartialRunError is the refusal to sign a run in which an attestor failed
// without recordable evidence (#25423). Such a collection would be a signed
// statement of evidence for a step that did not complete: a policy that reads
// only the attestors that did succeed (material, product) would pass it. So
// nothing is signed: no collection, no exported attestation, no companion.
//
// Not refused: a failure whose evidence is recorded (attestation.DetectionError:
// the wrapped command exited non-zero, a scan found what it was told to fail
// on), a SoftError (the attestor had nothing to observe), and any failure under
// RunWithIgnoreErrors.
//
// Unwrap returns the aggregate, so errors.As(err, **AttestorRunErrors) still
// reaches every leg.
type PartialRunError struct {
	// Failed names the attestors that stopped the signing, sorted.
	Failed []string
	Errs   *AttestorRunErrors
}

func (e *PartialRunError) Error() string {
	return fmt.Sprintf("refusing to sign: attestor %s failed without recordable evidence, so nothing was signed or written "+
		"(a collection without it would be signed evidence for a step that did not complete): %v",
		strings.Join(e.Failed, ", "), e.Errs)
}

func (e *PartialRunError) Unwrap() error { return e.Errs }

// attestorLegs is the per-attestor failure list of a completed run, in
// completion order, softened by the caller's RunWithSoftenLegs.
func attestorLegs(ro runOptions, runCtx *attestation.AttestationContext) *AttestorRunErrors {
	legs := make([]AttestorErrorLeg, 0)
	for _, r := range runCtx.CompletedAttestors() {
		if r.Error != nil {
			legs = append(legs, AttestorErrorLeg{Attestor: r.Attestor.Name(), Err: fmt.Errorf("attestor %s failed: %w", r.Attestor.Name(), r.Error)})
		}
	}
	agg := &AttestorRunErrors{Legs: legs}
	if ro.softenLegs != nil && len(legs) > 0 {
		ro.softenLegs(agg)
	}
	return agg
}

// refusePartialRun is the PartialRunError for a run that has a fatal leg whose
// evidence is not recordable, or nil when the run may be signed.
func refusePartialRun(ro runOptions, agg *AttestorRunErrors) error {
	if ro.ignoreErrors {
		return nil
	}
	var failed []string
	for _, leg := range agg.FatalLegs() {
		if !evidenceIsRecordable(leg.Err) && !slices.Contains(failed, leg.Attestor) {
			failed = append(failed, leg.Attestor)
		}
	}
	if len(failed) == 0 {
		return nil
	}
	sort.Strings(failed)
	return &PartialRunError{Failed: failed, Errs: agg}
}

// RunResult contains the generated attestation collection as well as the signed DSSE envelope, if one was
// created.
//
// CollectionSubjects is the post-merge subject set for the collection-level statement —
// i.e. attestor-discovered subjects plus any entries supplied via RunWithAdditionalSubjects.
// It is populated for the collection RunResult regardless of whether the run was signed
// or insecure, so unsigned-envelope callers can reproduce the same subject set the signed
// path would have used. It is nil for per-attestor exported RunResults.
type RunResult struct {
	Collection         attestation.Collection
	SignedEnvelope     dsse.Envelope
	AttestorName       string
	CollectionSubjects map[string]cryptoutil.DigestSet
}

// Deprecated: Use RunWithExports instead
func Run(stepName string, opts ...RunOption) (RunResult, error) {
	results, err := run(stepName, opts)
	if len(results) == 0 {
		return RunResult{}, err
	} else if len(results) > 1 {
		return RunResult{}, errors.New("expected a single result, got multiple")
	}

	return results[0], err
}

func RunWithExports(stepName string, opts ...RunOption) ([]RunResult, error) {
	return run(stepName, opts)
}

func run(stepName string, opts []RunOption) ([]RunResult, error) { //nolint:gocognit,gocyclo,funlen
	ro := runOptions{
		stepName:     stepName,
		insecure:     false,
		ignoreErrors: false,
	}

	for _, opt := range opts {
		opt(&ro)
	}

	result := []RunResult{}
	if err := validateRunOpts(ro); err != nil {
		return result, err
	}

	runCtx, err := attestation.NewContext(stepName, ro.attestors, ro.attestationOpts...)
	if err != nil {
		return result, fmt.Errorf("failed to create attestation context: %w", err)
	}

	if err = runCtx.RunAttestors(); err != nil {
		return result, fmt.Errorf("failed to run attestors: %w", err)
	}

	if err := checkBeforeSigning(runCtx); err != nil {
		return result, err
	}

	// Decide whether this run may be signed at all BEFORE anything is: a
	// companion or exported attestation signed and then discarded would
	// still have reached the signer (a node, a TSA).
	failures := attestorLegs(ro, runCtx)
	if err := refusePartialRun(ro, failures); err != nil {
		return result, err
	}

	// Compute the parent-subject pool ONCE: the union of subjects from
	// every non-exported attestor (git, material, product, …) plus the
	// user-supplied additional subjects. This is the same anchor set the
	// wrapping collection envelope's subjects[] will carry.
	//
	// Each exported sidecar envelope (sbom, slsa, link, vex, …) is then
	// signed with `parentSubjects ∪ exporter.Subjects()`. Without this,
	// the sidecar only carries its own internal subjects (file digests
	// of the predicate body), which don't overlap with the seed subjects
	// users pass to `cilock verify -s <commit>` — verify's
	// ExternalAttestation lookup returns 0 envelopes even though the
	// sidecar is on disk and signed by a trusted functionary. Bug
	// surfaced by the prometheus blind-test (cf. `cilock policy
	// from-bundles` sidecar discovery, PR #186).
	parentSubjects := collectParentSubjects(runCtx, ro.additionalSubjects)

	// A collection over the signing limit first asks its attestors to move
	// their bulk into signed companions (attestation.SizeDetacher). It runs
	// here, before the companion loop below, so a companion created now is
	// signed and ordered ahead of the collection that names it.
	detached, err := detachForSize(ro, runCtx)
	if err != nil {
		return result, err
	}

	for _, r := range runCtx.CompletedAttestors() {
		if r.Error != nil { //nolint:nestif
			// A failure whose evidence is still recorded (a detection: the
			// wrapped command exited non-zero) puts the attestor in the
			// collection, so its companions are signed too. Otherwise the
			// collection names a companion -- command-run's trace -- that was
			// never written.
			if evidenceIsRecordable(r.Error) {
				companions, err := signCompanions(ro, r)
				if err != nil {
					return result, err
				}
				result = append(result, companions...)
			}
		} else {
			// Companions (attestation.CompanionExporter) FIRST, and as its own
			// statement rather than a branch of the export chain below.
			//
			// Two reasons for both choices. A companion exporter stays IN the
			// collection, so it is not an alternative to Exporter/MultiExporter
			// — an attestor can be a companion exporter and neither, or both.
			// And the Exporter branch below can `continue` (when Export() is
			// false), which would silently skip a companion if this sat after
			// it. Running first makes the companion independent of whatever
			// else the attestor happens to implement.
			//
			// Ordering: companions are appended here, ahead of the collection
			// result appended after this loop, which is what makes a consumer
			// storing results in order store the manifest BEFORE the envelope
			// that references it — and abort on a failed manifest store before
			// the collection is ever stored.
			companions, err := signCompanions(ro, r)
			if err != nil {
				return result, err
			}
			result = append(result, companions...)

			// Check if this is a MultiExporter first
			if multiExporter, ok := r.Attestor.(attestation.MultiExporter); ok {
				// Create individual attestations for each exported attestor
				for _, exportedAttestor := range multiExporter.ExportedAttestations() {
					// Guard against nil entries in ExportedAttestations to prevent
					// nil pointer panics (R3-233). This code path has no recover(),
					// so a nil entry would crash the entire process.
					if exportedAttestor == nil {
						log.Warnf("MultiExporter %s returned nil attestor in ExportedAttestations(), skipping", r.Attestor.Name())
						continue
					}

					var envelope dsse.Envelope
					var ownSubjects map[string]cryptoutil.DigestSet

					// Get subjects if the exported attestor implements Subjecter
					if subjecter, ok := exportedAttestor.(attestation.Subjecter); ok {
						ownSubjects = subjecter.Subjects()
					}

					if !ro.insecure {
						envelope, err = createAndSignEnvelope(exportedAttestor, exportedAttestor.Type(), mergeCollectionSubjects(parentSubjects, ownSubjects), ro.leadingSubjects(), ro.maxStatementBytes, ro.signStatement)
						if err != nil {
							return result, fmt.Errorf("failed to sign envelope for %s: %w", exportedAttestor.Name(), err)
						}
					}

					// Create attestor name combining parent and exported attestor names
					attestorName := fmt.Sprintf("%s/%s", r.Attestor.Name(), exportedAttestor.Name())
					result = append(result, RunResult{SignedEnvelope: envelope, AttestorName: attestorName})
				}
				// Skip regular Exporter processing for MultiExporter attestors
			} else if exporter, ok := r.Attestor.(attestation.Exporter); ok {
				if !exporter.Export() {
					log.Debugf("%s attestor not configured to be exported as its own attestation", r.Attestor.Name())
					continue
				}
				if subjecter, ok := r.Attestor.(attestation.Subjecter); ok {
					var envelope dsse.Envelope
					if !ro.insecure {
						envelope, err = createAndSignEnvelope(r.Attestor, r.Attestor.Type(), mergeCollectionSubjects(parentSubjects, subjecter.Subjects()), ro.leadingSubjects(), ro.maxStatementBytes, ro.signStatement)
						if err != nil {
							return result, fmt.Errorf("failed to sign envelope: %w", err)
						}
					}
					result = append(result, RunResult{SignedEnvelope: envelope, AttestorName: r.Attestor.Name()})
				}
			}
		}
	}
	// The collection is signed when every failure left recordable evidence
	// (a detection: secretscan findings, a non-zero command exit) or had
	// nothing to observe (soft), so that evidence is captured for
	// post-incident analysis and policy verification; refusePartialRun above
	// stopped every other failure. See evidenceIsRecordable.
	//
	// Errors are returned as a typed AttestorRunErrors so callers (the
	// `cilock run` CLI) can split soft errors (attestor had nothing to do)
	// from fatal ones (contract violation). See finding #221.
	var attestorErr error
	if !ro.ignoreErrors && len(failures.Legs) > 0 {
		attestorErr = failures
	}

	collectionResult, collectionType := buildCollection(ro, runCtx)
	if !ro.insecure {
		collectionResult.SignedEnvelope, err = createAndSignEnvelope(collectionResult.Collection, collectionType, collectionResult.CollectionSubjects, ro.leadingSubjects(), ro.maxStatementBytes, ro.signStatement)
		var tooLarge *StatementTooLargeError
		if errors.As(err, &tooLarge) {
			tooLarge.Detached = detached
		}
		if err != nil {
			return result, fmt.Errorf("failed to sign collection: %w", err)
		}
	}
	result = append(result, collectionResult)

	return result, attestorErr
}

// collectionMembers is every attestor whose evidence is recordable and that is
// not exported as its own envelope.
func collectionMembers(runCtx *attestation.AttestationContext) []attestation.CompletedAttestor {
	var members []attestation.CompletedAttestor
	for _, completed := range runCtx.CompletedAttestors() {
		if !evidenceIsRecordable(completed.Error) {
			continue
		}
		// Skip MultiExporter attestors as they export their own attestations
		if _, ok := completed.Attestor.(attestation.MultiExporter); ok {
			continue
		}
		// Skip attestors that implement Exporter and want to be exported separately
		if exporter, ok := completed.Attestor.(attestation.Exporter); ok && exporter.Export() {
			continue
		}
		members = append(members, completed)
	}
	return members
}

// buildCollection assembles the collection result from collectionMembers.
func buildCollection(ro runOptions, runCtx *attestation.AttestationContext) (RunResult, string) {
	attestorsForCollection := collectionMembers(runCtx)

	var collectionResult RunResult
	collectionResult.Collection = attestation.NewCollection(ro.stepName, attestorsForCollection)
	// An attestor whose evidence is not recordable is still named, with its
	// failure class, so a verifier can tell "attempted and failed" from
	// "never ran" (#10618). Such a collection is v0.2; one with no failure
	// signs v0.1 exactly as before.
	collectionResult.Collection.FailedAttestors = failedAttestors(runCtx.CompletedAttestors())
	collectionType := attestation.CollectionType
	if len(collectionResult.Collection.FailedAttestors) > 0 {
		collectionType = attestation.CollectionTypeV02
	}
	// Merge user-supplied subjects into the collection's in-toto subject set.
	// User entries take precedence on key collision so an explicit override is
	// honoured deterministically. The merge runs for both signed and insecure
	// paths so downstream consumers that build unsigned envelopes from
	// CollectionSubjects see the same set the signed path would have used.
	collectionResult.CollectionSubjects = mergeCollectionSubjects(collectionResult.Collection.Subjects(), ro.additionalSubjects)
	return collectionResult, collectionType
}

// detachForSize measures the collection statement this run is about to sign
// and, only when it is over the signing limit, asks every collection attestor
// that can (attestation.SizeDetacher) to move its bulk into a signed
// companion. It returns what moved. The collection is rebuilt and measured
// again when it is signed; a statement still over is refused there, with
// this list attached. Exported attestors sign their own envelopes and are not
// asked: their size is their own statement's.
func detachForSize(ro runOptions, runCtx *attestation.AttestationContext) ([]string, error) {
	if ro.maxStatementBytes <= 0 {
		return nil, nil
	}
	coll, typ := buildCollection(ro, runCtx)
	stmt, err := marshalStatement(coll.Collection, typ, coll.CollectionSubjects, ro.leadingSubjects())
	if err != nil {
		return nil, fmt.Errorf("measure collection: %w", err)
	}
	if len(stmt) <= ro.maxStatementBytes {
		return nil, nil
	}
	var moved []string
	for _, completed := range collectionMembers(runCtx) {
		d, ok := completed.Attestor.(attestation.SizeDetacher)
		if !ok {
			continue
		}
		if what, ok := d.DetachForSize(); ok {
			log.Infof("statement is %d bytes, over the %d-byte limit: moved the %s into a signed companion", len(stmt), ro.maxStatementBytes, what)
			moved = append(moved, what)
		}
	}
	return moved, nil
}

// signCompanions signs the companion envelopes (attestation.CompanionExporter)
// of one completed attestor whose evidence goes in the collection.
func signCompanions(ro runOptions, r attestation.CompletedAttestor) ([]RunResult, error) {
	companionExporter, ok := r.Attestor.(attestation.CompanionExporter)
	if !ok {
		return nil, nil
	}
	var out []RunResult
	var err error
	for _, companion := range companionExporter.Companions() {
		// Same nil guard as the MultiExporter path: this code has no
		// recover(), so a nil entry would crash the process.
		if companion == nil {
			log.Warnf("CompanionExporter %s returned a nil companion, skipping", r.Attestor.Name())
			continue
		}

		var envelope dsse.Envelope
		var ownSubjects map[string]cryptoutil.DigestSet
		if subjecter, ok := companion.(attestation.Subjecter); ok {
			ownSubjects = subjecter.Subjects()
		}

		if !ro.insecure {
			// OWN SUBJECTS ONLY — parentSubjects is deliberately not
			// merged in here. See the CompanionExporter doc comment:
			// a companion must not be reachable from a commit-keyed
			// lookup, only by one subject-graph hop from the tree
			// root it carries.
			// Companions are exempt from maxStatementBytes (0 here): by the
			// contract above they are never reached from a commit-keyed
			// lookup, so a push evaluation never opens one, and each kind
			// carries its own ceiling (fileinventory.MaxBytes, the material
			// manifest's inclusionproof.MaxManifestBytes) and its own upload
			// consent. A 4 MiB ceiling here would refuse --material-manifest
			// on any repository with a few thousand files.
			subjects, leading := ro.companionFraming(ownSubjects)
			envelope, err = createAndSignEnvelope(companion, companion.Type(), subjects, leading, 0, ro.signStatement)
			if err != nil {
				return nil, fmt.Errorf("failed to sign companion envelope for %s/%s: %w", r.Attestor.Name(), companion.Name(), err)
			}
		}

		attestorName := fmt.Sprintf("%s/%s", r.Attestor.Name(), companion.Name())
		out = append(out, RunResult{SignedEnvelope: envelope, AttestorName: attestorName})
	}
	return out, nil
}

// checkBeforeSigning asks every attestor that can go stale whether what it
// measured still holds, before anything is signed (see
// attestation.SigningGuard). It runs on the insecure path too: an unsigned
// collection naming a stale commit is the same false claim.
//
// An attestor whose error is a DetectionError still has its evidence signed
// (evidenceIsRecordable), so its guard still runs: cred-leak's guard must hold
// in the strict mode too, where any finding is a DetectionError (#25645).
//
// A step whose command never started (attestation.ErrCommandNotStarted) has
// nothing to attest: nothing is signed, companions and sidecars included,
// whatever else ran.
func checkBeforeSigning(runCtx *attestation.AttestationContext) error {
	for _, completed := range runCtx.CompletedAttestors() {
		if completed.Error != nil && errors.Is(completed.Error, attestation.ErrCommandNotStarted) {
			return fmt.Errorf("refusing to sign: attestor %s: %w", completed.Attestor.Name(), completed.Error)
		}
	}
	for _, completed := range runCtx.CompletedAttestors() {
		if !evidenceIsRecordable(completed.Error) {
			continue
		}
		guard, ok := completed.Attestor.(attestation.SigningGuard)
		if !ok {
			continue
		}
		if err := guard.CheckBeforeSigning(); err != nil {
			return fmt.Errorf("refusing to sign: attestor %s: %w", completed.Attestor.Name(), err)
		}
	}
	return nil
}

// collectParentSubjects walks the completed attestors and assembles
// the subject pool that the wrapping collection envelope will carry.
// Subjects from any attestor opting OUT of the collection (i.e.,
// implementing Exporter with Export()==true, or MultiExporter) are
// excluded — those attestors carry their own subjects in their
// sidecar envelopes, and inheriting them here would create a
// circular subject graph (sidecar carrying its own digest as a
// subject to itself).
//
// User-supplied additional subjects are merged on top with precedence
// matching mergeCollectionSubjects.
//
// This pool is then unioned with each exported attestor's own
// subjects when signing its sidecar — see the export loop in run().
// Without it, a sidecar's subjects don't overlap with the seed
// subjects users pass to `cilock verify -s <commit>`, and
// ExternalAttestation lookups fail with "not found" even though the
// envelope is loaded and trusted.
// evidenceIsRecordable reports whether a completed attestor's payload belongs
// in the signed collection, given the error (if any) it returned.
//
// Attestors observe and record; policy gates. That makes an attestor's error
// return a statement about the OBSERVATION, not about the subject:
//
//   - nil — observed cleanly. Record it.
//   - attestation.DetectionError — observed successfully, and reported a
//     verdict the operator configured (e.g. secretscan's
//     --attestor-secretscan-fail-on-detection firing on a real secret). The
//     scan SUCCEEDED, so the payload is the only record that the finding ever
//     happened. Record it. The error still counts as a fatal leg, so the CLI
//     exit code is unchanged.
//   - any other error — could not observe (tool missing, unreadable file,
//     unparseable output). The payload is partial, and recording it would
//     assert a clean result that was never established. Drop it.
//
// The third case is why this is a predicate and not just `err == nil`: before
// it existed, secretscan returned a plain error when it FOUND secrets, so
// "I found secrets" removed its own evidence from the collection and a
// findings-positive scan became indistinguishable from one that never ran.
// The guard failed OPEN, in the direction of silence.
//
// The rule itself lives in attestation.EvidenceIsRecordable so an attestor's
// own tests can assert against the real predicate rather than a copy of it.
func evidenceIsRecordable(err error) bool {
	return attestation.EvidenceIsRecordable(err)
}

// failedAttestors names each attestor whose evidence was not recordable, by
// name and failure class only, sorted by name with one record per name.
func failedAttestors(completed []attestation.CompletedAttestor) []attestation.FailedAttestor {
	byName := make(map[string]attestation.FailureClass)
	for _, c := range completed {
		if evidenceIsRecordable(c.Error) {
			continue
		}
		if _, seen := byName[c.Attestor.Name()]; !seen {
			byName[c.Attestor.Name()] = attestation.ClassifyFailure(c.Error)
		}
	}
	out := make([]attestation.FailedAttestor, 0, len(byName))
	for name, class := range byName {
		out = append(out, attestation.FailedAttestor{Name: name, Class: class})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if len(out) == 0 {
		return nil
	}
	return out
}

func collectParentSubjects(runCtx *attestation.AttestationContext, additional map[string]cryptoutil.DigestSet) map[string]cryptoutil.DigestSet {
	pool := make(map[string]cryptoutil.DigestSet)
	for _, completed := range runCtx.CompletedAttestors() {
		// Same predicate as the collection filter: an attestor whose evidence
		// is recorded must also contribute its subjects, or the collection
		// would carry an attestation whose subjects the envelope never anchors.
		if !evidenceIsRecordable(completed.Error) {
			continue
		}
		// Skip attestors that emit their own sidecar — we're computing
		// the *non-sidecar* subject pool.
		if _, ok := completed.Attestor.(attestation.MultiExporter); ok {
			continue
		}
		if exp, ok := completed.Attestor.(attestation.Exporter); ok && exp.Export() {
			continue
		}
		subjecter, ok := completed.Attestor.(attestation.Subjecter)
		if !ok {
			continue
		}
		for name, digest := range subjecter.Subjects() {
			pool[name] = digest
		}
	}
	return mergeCollectionSubjects(pool, additional)
}

// mergeCollectionSubjects returns the union of attestor-discovered subjects
// (base) and user-supplied additional subjects. On key collision the user
// entry wins. Returns nil if both inputs are empty so callers can distinguish
// "no subjects" from "empty map". Safe to call with either argument nil.
func mergeCollectionSubjects(base, additional map[string]cryptoutil.DigestSet) map[string]cryptoutil.DigestSet {
	if len(base) == 0 && len(additional) == 0 {
		return nil
	}
	merged := make(map[string]cryptoutil.DigestSet, len(base)+len(additional))
	for name, digest := range base {
		merged[name] = digest
	}
	for name, digest := range additional {
		merged[name] = digest
	}
	return merged
}

func validateRunOpts(ro runOptions) error {
	if ro.stepName == "" {
		return fmt.Errorf("step name is required")
	}

	if ro.envelopeSigner != nil {
		if len(ro.signers) > 0 || len(ro.timestampers) > 0 || ro.insecure {
			return fmt.Errorf("an envelope signer cannot be combined with signers, timestampers or insecure mode")
		}
		return nil
	}

	if len(ro.signers) == 0 && !ro.insecure {
		return fmt.Errorf("at least one signer is required if not in insecure mode")
	}

	return nil
}

// createAndSignEnvelope frames predicate in an in-toto statement and signs
// it with sign. The subjects named in leading come first in the statement (see
// intoto.NewStatementV1WithLeadingSubjects). maxStatementBytes is checked on the exact statement bytes handed to
// sign, so an oversized statement is refused before any signature or
// timestamp exists for it (zero disables the check).
//
// An oversized statement gets one chance to fit: every attestor in it that
// implements attestation.SizeReducer is asked to bound its evidence, and the
// statement is rebuilt and measured again. Still over is refused as before.
func createAndSignEnvelope(predicate interface{}, predType string, subjects map[string]cryptoutil.DigestSet, leading []string, maxStatementBytes int, sign EnvelopeSigner) (dsse.Envelope, error) {
	stmtJSON, err := marshalStatement(predicate, predType, subjects, leading)
	if err != nil {
		return dsse.Envelope{}, err
	}
	if err := CheckStatementSize(stmtJSON, predType, maxStatementBytes); err != nil {
		if !reduceForSize(predicate) {
			return dsse.Envelope{}, err
		}
		if stmtJSON, err = marshalStatement(predicate, predType, subjects, leading); err != nil {
			return dsse.Envelope{}, err
		}
		if err := CheckStatementSize(stmtJSON, predType, maxStatementBytes); err != nil {
			return dsse.Envelope{}, err
		}
	}

	env, err := sign(intoto.PayloadType, stmtJSON)
	if err != nil {
		return dsse.Envelope{}, err
	}
	// A caller can persist partial results on error. Never return an export
	// whose actual signing certificate the attestor refuses.
	if check, ok := predicate.(interface{ CheckExportSigners([][]byte) error }); ok {
		certs := make([][]byte, len(env.Signatures))
		for i, sig := range env.Signatures {
			certs[i] = bytes.Clone(sig.Certificate)
		}
		if err := check.CheckExportSigners(certs); err != nil {
			return dsse.Envelope{}, err
		}
	}
	return env, nil
}

func marshalStatement(predicate interface{}, predType string, subjects map[string]cryptoutil.DigestSet, leading []string) ([]byte, error) {
	data, err := json.Marshal(&predicate)
	if err != nil {
		return nil, err
	}
	stmt, err := intoto.NewStatementV1WithLeadingSubjects(predType, data, subjects, leading)
	if err != nil {
		return nil, err
	}
	return json.Marshal(&stmt)
}

// reduceForSize asks every attestation.SizeReducer inside predicate (the
// predicate itself, or each entry of a collection) to bound its evidence, and
// reports whether any of them changed. Every reducer is asked, not just the
// first, so one call is all a statement gets.
func reduceForSize(predicate interface{}) bool {
	var attestors []interface{}
	switch p := predicate.(type) {
	case attestation.Collection:
		for _, a := range p.Attestations {
			attestors = append(attestors, a.Attestation)
		}
	case *attestation.Collection:
		for _, a := range p.Attestations {
			attestors = append(attestors, a.Attestation)
		}
	default:
		attestors = append(attestors, predicate)
	}
	changed := false
	for _, a := range attestors {
		if r, ok := a.(attestation.SizeReducer); ok && r.ReduceForSize() {
			changed = true
		}
	}
	return changed
}
