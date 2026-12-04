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
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/slsa/l3"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/cilock/internal/actionsjson"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
)

// verifyRejectionError is a refused verification with the per-step results
// that refused it. The message and the unwrap chain are exactly the error it
// wraps, so every existing caller sees what it saw before; `cilock policy
// prove` reads the step results to name the step and rule that refused,
// instead of scraping the log lines runVerify writes.
type verifyRejectionError struct {
	err   error
	steps map[string]policy.StepResult
	// report is set on a text-format denial with a step or external to
	// name; reportCommandError prints it.
	report *denialReport
}

func (e *verifyRejectionError) Error() string { return e.err.Error() }
func (e *verifyRejectionError) Unwrap() error { return e.err }

// requireInventoryArtifactBinding refuses a verdict in which no passed step
// binds the artifact the operator named, as a top-level subject or as a
// root-verified product/material leaf. A policy that other evidence satisfies
// says nothing about THIS artifact: before #10648 the unbound case exited 0
// with a note, so a gate verifying "$ARTIFACT --subjects sha1:$COMMIT" passed
// any file at all. The single-leaf root is a discovery hint, not a binding.
func requireInventoryArtifactBinding(digest string, results map[string]policy.StepResult, manifests manifestIndex, lookup func(string) ([]byte, bool)) error {
	return requireArtifactBinding("sha256:"+digest, results, nil, manifests, lookup)
}

// requireArtifactBinding is requireInventoryArtifactBinding for an
// algorithm-qualified digest ("sha256:<hex>", "dirHash:<h1>"). In a policy
// of only externalAttestations (a VSA chain), a digest every external's
// passed statement names as a subject binds too: the policy passed on
// exactly those statements, and before #24940 such a verify refused the very
// file the VSA was about (externalBoundDigests).
func requireArtifactBinding(qualified string, results map[string]policy.StepResult, externals map[string]policy.ExternalResult, manifests manifestIndex, lookup func(string) ([]byte, bool)) error {
	supplied := []string{qualified}
	if len(matchedBindings(supplied, results, manifests)) > 0 || len(externalBindings(supplied, results, externals)) > 0 {
		return nil
	}
	modern := false
	for _, result := range results {
		for _, pc := range result.Passed {
			coll, err := pc.ChainCollection()
			if err != nil {
				return err
			}
			modern = loadCollectionInventories(coll, manifests, lookup) || modern
		}
	}
	if len(matchedBindings(supplied, results, manifests)) > 0 {
		return nil
	}
	if modern {
		return fmt.Errorf("artifact %s is not bound by any verified step or external attestation: artifact inclusion requires a matching verified file inventory; details are omitted, unavailable, invalid, or do not contain the artifact", qualified)
	}
	return fmt.Errorf("artifact %s is not bound by any verified step or external attestation: no passed collection or external attestation names it as a subject or a root-verified product/material leaf, so the policy passed on evidence about something else", qualified)
}

// requireVSASubjectBindings refuses to sign a VSA about a subject the verified
// evidence does not cover. A VSA states that each of its subjects passed the
// policy, so every subject must be a subject, or a root-verified product
// leaf, of a passed step. A digest that a passed step only CONSUMED (a
// material) is not enough: the policy judged what was done with it, not how
// it was made.
// In a policy of only externals (a VSA chain) a subject every external
// vouches for binds as well: the upstream VSA is the evidence, and its
// subject is what it vouches for (externalBoundDigests).
//
// --subjects digests are search seeds, and a plain verify keeps them so (an
// unbound one gets the "did NOT match" note). With --vsa-outfile they also
// become the VSA's subjects, and an unbound one used to be signed PASSED:
// `-f app.war --subjects sha256:<anything>` vouched for <anything>.
func requireVSASubjectBindings(subjects map[string]cryptoutil.DigestSet, results map[string]policy.StepResult, externals map[string]policy.ExternalResult, manifests manifestIndex, lookup func(string) ([]byte, bool)) error {
	bound := map[string]bool{}
	for _, result := range results {
		for _, pc := range result.Passed {
			if err := addProducedDigests(bound, pc, manifests, lookup); err != nil {
				return err
			}
		}
	}
	external := externalBoundDigests(results, externals)
	var unbound []string
	for _, ds := range subjects {
		qualified, err := qualifiedDigests(ds)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(qualified, func(d string) bool { return bound[d] }) && len(bindingsFor(qualified, external)) == 0 {
			unbound = append(unbound, strings.Join(qualified, "/"))
		}
	}
	if len(unbound) == 0 {
		return nil
	}
	sort.Strings(unbound)
	return fmt.Errorf("refusing to sign a VSA for %s: no passed step names it as a subject or a root-verified product and no passed external attestation names it as a subject, so the verified evidence says nothing about it; drop it from --subjects, or verify the evidence that produced it", strings.Join(unbound, ", "))
}

// addProducedDigests adds to bound, as algorithm:hex, every top-level subject
// of one passed collection and, when its leaves provably fold to the signed
// root, every product leaf. Material leaves are left out on purpose, and so
// are the top-level subjects that do not vouch for their value (an input such
// as the material tree root or a base image's docker materialdigest, or a
// lookup-only key: attestation.SubjectVouches): F17
// dropped material leaves but kept every top-level subject, so the empty
// material tree root, sha256(""), bound `-f <empty file>` and a VSA was signed
// for it. A hub value (attestation.IsHubValue) binds nothing either way.
func addProducedDigests(bound map[string]bool, pc policy.PassedCollection, manifests manifestIndex, lookup func(string) ([]byte, bool)) error {
	for _, subj := range pc.Collection.Statement.Subject {
		if !attestation.SubjectVouches(subj.Name) {
			continue
		}
		for algorithm, h := range subj.Digest {
			if !attestation.IsHubValue(h) {
				bound[algorithm+":"+h] = true
			}
		}
	}
	coll, err := pc.ChainCollection()
	if err != nil {
		return err
	}
	loadCollectionInventories(coll, manifests, lookup)
	if !leavesFoldToRoot(&coll, manifests) {
		return nil // no provable product leaves; only the top-level subjects bind
	}
	for _, a := range coll.Attestations {
		producer, ok := a.Attestation.(attestation.Producer)
		if !ok {
			continue
		}
		for _, product := range producer.Products() {
			if h := suppliedSHA256(product.Digest); h != "" && !attestation.IsHubValue(h) {
				bound["sha256:"+h] = true
			}
		}
	}
	return nil
}

// leavesFoldToRoot reports whether coll's product and material leaves are
// held and provably reconstruct its signed Merkle root, the condition under
// which a leaf is a binding (see appendCollectionBindings).
func leavesFoldToRoot(coll *attestation.Collection, manifests manifestIndex) bool {
	if coll.ManifestsPending() && coll.HydrateManifests(manifests.lookup) != nil {
		return false
	}
	return coll.ResolveInventories(manifests.lookup, "") == nil && coll.VerifyInlineLeaves() == nil
}

// qualifiedDigests returns a digest set as sorted algorithm:hex strings.
func qualifiedDigests(ds cryptoutil.DigestSet) ([]string, error) {
	names, err := ds.ToNameMap()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(names))
	for algorithm, h := range names {
		out = append(out, algorithm+":"+h)
	}
	sort.Strings(out)
	return out, nil
}

func loadCollectionInventories(coll attestation.Collection, manifests manifestIndex, lookup func(string) ([]byte, bool)) bool {
	modern := false
	for _, a := range coll.Attestations {
		reporter, ok := a.Attestation.(attestation.InventoryReporter)
		if !ok || reporter.InventoryReference() == nil {
			continue
		}
		modern = true
		ref := reporter.InventoryReference()
		if ref.State != fileinventory.StateDetached || lookup == nil {
			continue
		}
		if _, present := manifests[ref.Digest]; present {
			continue
		}
		if body, found := lookup(ref.Digest); found {
			manifests[ref.Digest] = body
		}
	}
	return modern
}

// VerifyVerdict is the machine-readable result of a passing `cilock verify`,
// emitted as a single JSON object on stdout under --format json. It answers the
// question a green verify otherwise leaves implicit: WHICH artifact bound, and
// to WHICH step's subject. An agent gating a release can branch on `passed`
// without parsing logr prose (though the exit code remains the canonical gate).
type VerifyVerdict struct {
	Passed bool `json:"passed"`
	// Verdict separates a policy decision from a verification that could not be
	// made: "passed", "denied" (the policy judged the evidence and refused it,
	// exit 1), or "error" (no verdict was reached: the evidence could not be read,
	// or an evaluator refused to answer; exit 2). A gate can tell an outage from a
	// denial without parsing prose, and must fail closed on both.
	Verdict string `json:"verdict"`
	// Error is the reason for an "error" verdict. On a "denied" verdict it is
	// exactly the error the command returns. It does not repeat what the
	// steps recorded (a rego deny message, a functionary refusal): that is in
	// Steps.
	Error string `json:"error,omitempty"`
	// Summary is the first line of Error on a "denied" verdict.
	Summary string `json:"summary,omitempty"`
	// Steps are the refused steps of a "denied" verdict, by name, each with
	// the text of every rejection it recorded, unclassified and in order.
	Steps []DenialStep `json:"steps,omitempty"`
	// Externals are the refused or missing required externals of a "denied"
	// verdict, by name, each with the text of every candidate refusal.
	Externals []DenialExternal `json:"externals,omitempty"`
	// Step is the (first) policy step whose collection passed and bound the
	// supplied artifact. Empty when no supplied artifact digest matched a
	// passing step's subject (e.g. the policy passed on a subject the operator
	// did not name on the command line).
	Step string `json:"step,omitempty"`
	// External is the passed external attestation whose subject bound the
	// supplied artifact, when no step did (a policy of only
	// externalAttestations, such as a VSA chain).
	External string `json:"external,omitempty"`
	// MatchedSubject is the algorithm-qualified digest (<algorithm>:<hex>) of the supplied
	// artifact that bound, paired with the observed subject name it matched.
	MatchedSubject string `json:"matchedSubject,omitempty"`
	// ObservedSubjectName is the in-toto subject name in the passing
	// collection that the supplied digest bound to.
	ObservedSubjectName string `json:"observedSubjectName,omitempty"`
	// SLSALevel is the SLSA Build level --slsa-level observed: 3, or 0 when
	// L3 was not verified (0 is "not observed", not "L0"). Only set in
	// --slsa-level mode.
	SLSALevel int `json:"slsaLevel,omitempty"`
	// SLSAFailures lists each L3 requirement the evidence did not meet.
	SLSAFailures []l3.Failure `json:"slsaFailures,omitempty"`
	// Standards is the observed SLSA Build and ALPS ceiling of the evidence
	// this verify accepted, with next steps. Never a verified level. Absent on
	// a failed verify: nothing was accepted to reason about.
	Standards *standards.Guidance `json:"standards,omitempty"`
	// PlatformAnchor says which root, if any, principal issuance was judged
	// against and which pin produced it. Set on every verdict that reached
	// evaluation.
	PlatformAnchor *PlatformAnchorReport `json:"platformAnchor,omitempty"`
	// PlatformSigner says which identity, if any, an ALPS 2 node registration
	// was judged against and which pin produced it. Set beside PlatformAnchor.
	PlatformSigner *PlatformSignerReport `json:"platformSigner,omitempty"`
	// ChangeList says where the change list behind class-scoped step selection
	// came from: "derived" from the commits being verified, or "unverified"
	// when the caller supplied it with --unverified-changed-paths. Absent when
	// no class map was given.
	ChangeList *ChangeListReport `json:"changeList,omitempty"`
	// PassedExternals names, on a passing verdict, each external attestation that passed and the
	// references (an Archivista gitoid, or the file it was read from) of the envelopes that decided it.
	// A caller that records which attestation stood for an artifact reads it here.
	PassedExternals []PassedExternalReport `json:"passedExternals,omitempty"`
	// WeakSigners names, on a passing verdict, each step that passed only on raw keys or
	// certificates valid for more than 24 hours, so no short-lived, job-bound signer stands
	// behind it. Weaker evidence, reported and not refused (verify_weak_signer.go).
	WeakSigners []WeakSignerStep `json:"weakSigners,omitempty"`
}

// PassedExternalReport is one passed external: its policy name and the sorted, distinct references of
// its passing envelopes, and for each the email SANs of the certificates that matched a functionary.
type PassedExternalReport struct {
	Name       string   `json:"name"`
	References []string `json:"references"`
	// Signers names, per passing envelope, the emails of the certificates the policy admitted as its
	// signer: each certificate matched a functionary and chained to the policy's roots. A caller that
	// records who approved (the lander's Human-Review-Signer) reads it here, never from the envelope
	// alone. Absent for an envelope whose admitted signers carry no email (a key, an agent's URI).
	Signers []PassedSignerReport `json:"signers,omitempty"`
}

// PassedSignerReport is one passing envelope's admitted signer emails, sorted and distinct.
type PassedSignerReport struct {
	Reference string   `json:"reference"`
	Emails    []string `json:"emails"`
}

// passedExternalsReport lists every external with at least one passing envelope that names a
// reference, by name. Rejected and superseded envelopes are not listed.
func passedExternalsReport(results map[string]policy.ExternalResult) []PassedExternalReport {
	var out []PassedExternalReport
	for _, name := range slices.Sorted(maps.Keys(results)) {
		var refs []string
		emails := map[string][]string{}
		for _, p := range results[name].Passed {
			if p.Envelope.Reference == "" {
				continue
			}
			refs = append(refs, p.Envelope.Reference)
			emails[p.Envelope.Reference] = append(emails[p.Envelope.Reference], signerEmails(p.Signers)...)
		}
		if len(refs) == 0 {
			continue
		}
		slices.Sort(refs)
		refs = slices.Compact(refs)
		r := PassedExternalReport{Name: name, References: refs}
		for _, ref := range refs {
			if e := emails[ref]; len(e) > 0 {
				slices.Sort(e)
				r.Signers = append(r.Signers, PassedSignerReport{Reference: ref, Emails: slices.Compact(e)})
			}
		}
		out = append(out, r)
	}
	return out
}

// signerEmails is the email SANs of the x509 verifiers among vs.
func signerEmails(vs []cryptoutil.Verifier) []string {
	var out []string
	for _, v := range vs {
		if x, ok := v.(*cryptoutil.X509Verifier); ok && x.Certificate() != nil {
			out = append(out, x.Certificate().EmailAddresses...)
		}
	}
	return out
}

// PlatformSignerReport names the signer source ("login-session",
// "explicit-pin" or "none") and the SAN and issuer compared, empty on "none".
type PlatformSignerReport struct {
	Source string `json:"source"`
	SAN    string `json:"san"`
	Issuer string `json:"issuer"`
}

// PlatformAnchorReport names the anchor source ("login-session",
// "explicit-pin" or "none") and the DER SHA-256 of each anchor root.
type PlatformAnchorReport struct {
	Source     string   `json:"source"`
	RootSHA256 []string `json:"rootSha256"`
}

const anchorSourceNone = "none"

// platformAnchorReport describes anchor, the roots verify actually judges
// issuance against: an anchor PEM that yields no root is "none".
func platformAnchorReport(anchor []*x509.Certificate, source string) *PlatformAnchorReport {
	r := &PlatformAnchorReport{Source: anchorSourceNone, RootSHA256: []string{}}
	if len(anchor) == 0 {
		return r
	}
	r.Source = source
	for _, c := range anchor {
		r.RootSHA256 = append(r.RootSHA256, certFingerprint(c))
	}
	return r
}

// platformSignerReport describes the identity an ALPS 2 node registration is
// judged against. It is "none" when that judgement cannot credit anything: no
// anchor root for the registration to chain to (registrationFacts returns
// empty facts), or a signer missing either field (isPlatformSigner matches
// nothing then), whatever source was recorded.
func platformSignerReport(anchor *PlatformAnchorReport, signer platformconfig.PlatformSigner, source string) *PlatformSignerReport {
	if anchor == nil || anchor.Source == anchorSourceNone || source == "" || signer.SAN == "" || signer.Issuer == "" {
		return &PlatformSignerReport{Source: anchorSourceNone}
	}
	return &PlatformSignerReport{Source: source, SAN: signer.SAN, Issuer: signer.Issuer}
}

// logPlatformSigner states the platform signer and its source, or that there
// is none and how to get one, so an uncredited node registration is never
// unexplained.
func logPlatformSigner(r *PlatformSignerReport) {
	if r.Source == anchorSourceNone {
		log.Info("no platform signer: an ALPS 2 node registration cannot be credited. Pin it with " +
			"--platform-signer-san and --platform-signer-issuer beside a platform-anchor pin, or verify from a `cilock login` session")
		return
	}
	log.Infof("platform signer: san %q issuer %q (source: %s)", r.SAN, r.Issuer, r.Source)
}

// logPlatformAnchor states the anchor and its source, or that there is none
// and how to get one, so a principal_issued of false is never unexplained.
func logPlatformAnchor(r *PlatformAnchorReport) {
	if r.Source == anchorSourceNone {
		log.Info("no platform anchor: principal issuance cannot be credited. Pin the platform root with " +
			"--platform-anchor-sha256 / --platform-anchor, or verify from a `cilock login` session")
		return
	}
	for _, d := range r.RootSHA256 {
		log.Infof("platform anchor: root sha256:%s (source: %s)", d, r.Source)
	}
}

// subjectBinding records one supplied-artifact → passing-step binding for the
// human + JSON verdict.
type subjectBinding struct {
	digest      string // algorithm:hex of the supplied artifact
	step        string // passing step whose collection it bound to
	external    string // passing external attestation it bound to, instead of a step
	subjectName string // observed subject name, or product/material leaf path
	viaLeaf     bool   // true when bound as a root-verified Merkle leaf, not a top-level subject
}

// suppliedSHA256 extracts the raw sha256 hex from a DigestSet, if present.
func suppliedSHA256(ds cryptoutil.DigestSet) string {
	if h, ok := ds[cryptoutil.DigestValue{Hash: crypto.SHA256, GitOID: false}]; ok {
		return h
	}
	return ""
}

// suppliedSet returns the non-empty algorithm-qualified digests as a lookup set.
func suppliedSet(supplied []string) map[string]struct{} {
	want := make(map[string]struct{}, len(supplied))
	for _, h := range supplied {
		if h != "" {
			want[h] = struct{}{}
		}
	}
	return want
}

// matchedBindings correlates the operator-supplied artifact digests against each
// passing step collection and returns one binding per supplied digest that
// PROVABLY bound — either to a top-level subject, or to a product/material Merkle
// leaf whose inline leaves were verified to reconstruct the signed root. It does
// NOT bind a digest merely because some step passed: a supplied artifact that
// matches neither a subject nor a verified leaf yields no binding (the previous
// behaviour falsely reported any passing step as an inclusion-proof binding).
// Bindings are sorted by step then digest for deterministic output.
func matchedBindings(supplied []string, stepResults map[string]policy.StepResult, manifests manifestIndex) []subjectBinding {
	want := bindableSet(supplied)
	if len(want) == 0 {
		return nil
	}
	var out []subjectBinding
	seen := make(map[string]struct{}, len(want))
	for step, res := range stepResults {
		for i := range res.Passed {
			out = appendCollectionBindings(out, seen, want, step, res.Passed[i], manifests)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].step != out[j].step {
			return out[i].step < out[j].step
		}
		return out[i].digest < out[j].digest
	})
	return out
}

// bindableSet is suppliedSet without hub values: sha256("") is every empty
// file and every empty Merkle root, so a match on a hub value says nothing
// about the operator's artifact.
func bindableSet(supplied []string) map[string]struct{} {
	want := suppliedSet(supplied)
	for d := range want {
		if _, h, ok := strings.Cut(d, ":"); ok && attestation.IsHubValue(h) {
			delete(want, d)
		}
	}
	return want
}

// externalBindings returns one binding per supplied digest the policy's
// externals vouch for, in digest order (externalBoundDigests).
func externalBindings(supplied []string, steps map[string]policy.StepResult, externals map[string]policy.ExternalResult) []subjectBinding {
	return bindingsFor(supplied, externalBoundDigests(steps, externals))
}

// bindingsFor picks, from bound, the bindings of the supplied digests that
// are not hub values, in digest order.
func bindingsFor(supplied []string, bound map[string]subjectBinding) []subjectBinding {
	var out []subjectBinding
	for d := range bindableSet(supplied) {
		if b, ok := bound[d]; ok {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].digest < out[j].digest })
	return out
}

// externalBoundDigests is every digest the externals of an external-only
// policy (a VSA chain) jointly vouch for: a top-level subject of a PASSED
// envelope of every external that was evaluated. A policy with steps binds
// through its steps alone: there an external is a check on the build (a scan
// of a library the build consumed), and its subject never passed the build
// steps. Requiring every external keeps the same rule between externals: a
// scan beside an upstream VSA does not vouch for what only the scan names. A
// rejected envelope binds nothing, and neither does a subject that does not
// vouch for its value (attestation.SubjectVouches). The binding names the
// first external by name.
func externalBoundDigests(steps map[string]policy.StepResult, externals map[string]policy.ExternalResult) map[string]subjectBinding {
	if len(steps) > 0 {
		return nil
	}
	var bound map[string]subjectBinding
	for _, name := range slices.Sorted(maps.Keys(externals)) {
		if externals[name].Skipped {
			continue
		}
		named := externalVouches(name, externals[name])
		if bound == nil {
			bound = named
			continue
		}
		for d := range bound {
			if _, ok := named[d]; !ok {
				delete(bound, d)
			}
		}
	}
	return bound
}

// externalVouches is every digest a top-level, vouching subject of one of
// r's passed envelopes names, keyed algorithm:hex, first subject kept.
func externalVouches(name string, r policy.ExternalResult) map[string]subjectBinding {
	named := map[string]subjectBinding{}
	for _, p := range r.Passed {
		for _, subj := range p.Envelope.Statement.Subject {
			if !attestation.SubjectVouches(subj.Name) {
				continue
			}
			for algorithm, h := range subj.Digest {
				d := algorithm + ":" + h
				if _, dup := named[d]; !dup {
					named[d] = subjectBinding{digest: d, external: name, subjectName: subj.Name}
				}
			}
		}
	}
	return named
}

// appendCollectionBindings adds, to out, every supplied-digest binding found in
// one passing collection: first its top-level subjects, then — only after the
// collection's inline Merkle leaves are verified to reconstruct the signed root
// (VerifyInlineLeaves) — its product/material leaf digests. The root check is
// what makes a leaf binding a real inclusion proof rather than a guess: a leaf
// set that does not fold to the signed root is ignored, never bound.
func appendCollectionBindings(out []subjectBinding, seen, want map[string]struct{}, step string, pc policy.PassedCollection, manifests manifestIndex) []subjectBinding {
	add := func(digest, name string, viaLeaf bool) {
		if _, isWanted := want[digest]; !isWanted {
			return
		}
		key := step + "\x00" + digest
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, subjectBinding{digest: digest, step: step, subjectName: name, viaLeaf: viaLeaf})
	}
	for _, subj := range pc.Collection.Statement.Subject {
		for algorithm, h := range subj.Digest {
			if h != "" {
				add(algorithm+":"+h, subj.Name, false)
			}
		}
	}
	// Trust product/material leaves only when they provably reconstruct the
	// signed Merkle root — otherwise a tampered or inconsistent leaf set could
	// forge a binding for an artifact the producer never actually built.
	//
	// HydratedCollection, not Collection.Collection: pass-time compaction
	// (#7572) drops the decoded bodies from the stored result, and the leaf
	// set lives in those bodies — reading the compact form would silently
	// skip every leaf binding. The accessor re-decodes from the retained
	// signed payload on demand.
	coll, err := pc.ChainCollection()
	if err != nil {
		log.Debugf("failed to hydrate collection %s for leaf bindings: %v", pc.Collection.Reference, err)
		return out
	}
	// Bind material leaves ONLY from a tree we actually hold the leaves for.
	//
	// When the leaves are detached and the manifest is not among the loaded
	// envelopes, Materials() is empty and nothing here binds — which is the
	// correct outcome: the verdict must not report a leaf binding it cannot
	// demonstrate. Hydration is attempted first so a manifest that IS present
	// produces the same binding lines an inline attestation would.
	if coll.ManifestsPending() {
		if err := coll.HydrateManifests(manifests.lookup); err != nil {
			// Not fatal to the verdict: verification itself already ran and
			// reached its own conclusion about this collection. This only
			// costs the binding DETAIL lines, so say so and bind what we can.
			log.Debugf("collection %s: material manifest unresolved, leaf bindings omitted: %v", pc.Collection.Reference, err)
		}
	}
	if err := coll.ResolveInventories(manifests.lookup, ""); err != nil {
		log.Debugf("collection %s: inventory invalid, leaf bindings omitted: %v", pc.Collection.Reference, err)
		return out
	}
	if coll.VerifyInlineLeaves() != nil {
		return out
	}
	for path, ds := range coll.Artifacts() {
		if h := suppliedSHA256(ds); h != "" {
			add("sha256:"+h, path, true)
		}
	}
	return out
}

// buildVerifyVerdict assembles the verdict from the supplied artifact digests
// and the passing step results. Pure given its inputs so the binding logic is
// unit-testable without a live verify. When no supplied digest provably bound,
// the binding fields are left EMPTY — the policy still passed (Passed=true) on
// its own subjects, but cilock does not claim the operator's artifact bound when
// it did not.
func buildVerifyVerdict(supplied []string, stepResults map[string]policy.StepResult, externals map[string]policy.ExternalResult, manifests manifestIndex) VerifyVerdict {
	v := VerifyVerdict{Passed: true, Verdict: VerdictPassed}
	b := matchedBindings(supplied, stepResults, manifests)
	if len(b) == 0 {
		b = externalBindings(supplied, stepResults, externals)
	}
	if len(b) > 0 {
		v.Step = b[0].step
		v.External = b[0].external
		v.MatchedSubject = b[0].digest
		v.ObservedSubjectName = b[0].subjectName
	}
	return v
}

// writeVerifyBindingLines prints one "verified: <digest> bound to step ..." line
// per supplied artifact that PROVABLY bound (a top-level subject, or a
// root-verified product/material leaf), so a passing verify confirms the binding
// was to the operator's file at a glance. A supplied artifact that bound to
// neither gets an explicit "did NOT match" note instead of a fabricated binding
// — falsely reporting an artifact binding in a supply-chain verifier is
// evidence-integrity critical. Written to stderr alongside the evidence log.
func writeVerifyBindingLines(w io.Writer, supplied []string, stepResults map[string]policy.StepResult, externals map[string]policy.ExternalResult, manifests manifestIndex) {
	if len(supplied) == 0 {
		return
	}
	bound := make(map[string]struct{}, len(supplied))
	for _, b := range matchedBindings(supplied, stepResults, manifests) {
		bound[b.digest] = struct{}{}
		if b.viaLeaf {
			_, _ = fmt.Fprintf(w, "verified: %s bound to step %q as a product/material leaf %q (Merkle inclusion, root-verified)\n", b.digest, b.step, shortSubjectName(b.subjectName)) //nolint:gosec // CLI verdict to stderr, not an HTTP/HTML sink — G705 taint false positive.
		} else {
			_, _ = fmt.Fprintf(w, "verified: %s bound to step %q subject %q\n", b.digest, b.step, shortSubjectName(b.subjectName)) //nolint:gosec // CLI verdict to stderr, not an HTTP/HTML sink — G705 taint false positive.
		}
	}
	for _, b := range externalBindings(supplied, stepResults, externals) {
		if _, done := bound[b.digest]; done {
			continue
		}
		bound[b.digest] = struct{}{}
		_, _ = fmt.Fprintf(w, "verified: %s bound to external attestation %q subject %q\n", b.digest, b.external, shortSubjectName(b.subjectName)) //nolint:gosec // CLI verdict to stderr, not an HTTP/HTML sink — G705 taint false positive.
	}
	for _, h := range supplied {
		if h == "" {
			continue
		}
		if _, ok := bound[h]; ok {
			continue
		}
		_, _ = fmt.Fprintf(w, "note: supplied artifact %s did NOT match any verified subject or product/material leaf — verify passed on the policy's other evidence; confirm you are verifying the intended %s\n", h, suppliedSubjectKind(h)) //nolint:gosec // CLI verdict to stderr, not an HTTP/HTML sink — G705 taint false positive.
	}
}

// suppliedSubjectKind names what an operator-supplied digest identifies, for
// the unmatched note's call to action. A digest declared sha1 is a git commit
// id — the only sha1 subject --subjects accepts (subjectDigestAlgorithms) and
// the only one the git attestor records — so the operator should confirm the
// COMMIT they meant. Telling them to confirm "the intended file" sent the
// reporter of #9310 looking for a file that never existed. Everything else
// cilock computes or accepts is a file or directory digest.
func suppliedSubjectKind(digest string) string {
	if strings.HasPrefix(digest, "sha1:") {
		return "commit"
	}
	return "file"
}

// shortSubjectName trims the common attestation predicate-URI prefix from a
// subject name for the human verdict line, mirroring the run summary so a
// "git/v0.1/remote:..." reads instead of the full URI. Names without the prefix
// are returned unchanged.
func shortSubjectName(name string) string {
	const prefix = "https://aflock.ai/attestations/"
	if rest, ok := strings.CutPrefix(name, prefix); ok {
		return rest
	}
	return name
}

// findTrustMismatch scans the top-level verify error AND every step rejection
// reason for a dsse.TrustNameKeyMismatchError (same Common Name, different key
// — the "wrong platform" trust failure). It returns the first one found, or
// nil. The per-step Reasons are the reliable carrier: the dsse diagnostic is
// wrapped into a CollectionVerificationResult error, which the policy engine
// joins into RejectedCollection.Reason, so errors.As reaches it here even
// though the workflow's own top-level error is generic.
func findTrustMismatch(verifyErr error, stepResults map[string]policy.StepResult) *dsse.TrustNameKeyMismatchError {
	var tm *dsse.TrustNameKeyMismatchError
	if errors.As(verifyErr, &tm) {
		return tm
	}
	for _, result := range stepResults {
		for _, rejected := range result.Rejected {
			if rejected.Reason == nil {
				continue
			}
			if errors.As(rejected.Reason, &tm) {
				return tm
			}
		}
	}
	return nil
}

// writeVerifyVerdictJSON emits the verdict as a single indented JSON object plus
// newline. This is the only thing written to stdout under --format json.
func writeVerifyVerdictJSON(w io.Writer, v VerifyVerdict) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal verify verdict: %w", err)
	}
	if _, err := w.Write(actionsjson.Escape(append(b, '\n'))); err != nil {
		return fmt.Errorf("write verify verdict: %w", err)
	}
	return nil
}

// Verdicts and exit codes of a policy verify (`cilock verify -p`).
const (
	VerdictPassed = "passed"
	VerdictDenied = "denied"
	VerdictError  = "error"

	ExitDenied = 1
	ExitError  = 2
)

// VerifyExitError carries the exit code of a failed policy verify: ExitDenied
// when the policy refused evidence it read, ExitError when verification could
// not be carried out. Execute exits with Code.
type VerifyExitError struct {
	Code int
	Err  error
}

func (e *VerifyExitError) Error() string { return e.Err.Error() }
func (e *VerifyExitError) Unwrap() error { return e.Err }

// ExitCode is read by Execute through errors.As.
func (e *VerifyExitError) ExitCode() int { return e.Code }

// classifyVerifyFailure tells a denial (the policy judged evidence it read) from a
// verification that reached no verdict (policy.NoVerdict: the evidence could not
// be read, an evaluator refused to answer, or the external assignments could not
// all be tried). Exit 2 is never a pass: a gate must fail closed on it too.
func classifyVerifyFailure(err error) (verdict string, code int) {
	if policy.NoVerdict(err) {
		return VerdictError, ExitError
	}
	return VerdictDenied, ExitDenied
}
