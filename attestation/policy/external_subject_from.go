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

package policy

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/source"
)

// An external keyed by evidence (SubjectFrom). A stock external is searched by
// the verify's own subjects, before any step runs, and passes when any
// candidate passes. That cannot say "the program each scan ran was built by
// main": the build's subjects are a main commit and its product tree, never
// the pushed commit, and one passing build would vouch for every scan. A
// SubjectFrom external is instead evaluated after the steps, once per passed
// collection of its step, keyed by a digest that collection recorded, and a
// collection with no admitting candidate is moved from Passed to Rejected. The
// step, and so the policy, pass only through collections that have one.
//
// Modelled in formal/cilock-evaluators (SubjectFrom.lean).

// SubjectFrom names where, in each passed collection of Step, the digest that
// keys this external is read, and how a candidate must carry it.
type SubjectFrom struct {
	// Step is the step whose passed collections are each held to the external.
	Step string `json:"step" jsonschema:"title=Step,description=The step whose passed collections are each held to this external"`
	// Attestation is the attestor type, in each of Step's collections, the
	// digest is read from (e.g. https://aflock.ai/attestations/command-run/v0.2).
	Attestation string `json:"attestation" jsonschema:"title=Attestation,description=Attestor type in the step's collection that records the digest"`
	// Path is the dotted path of the digest inside that attestor's predicate
	// (e.g. program.digest.sha256). The value must be 64 lower-case hex.
	Path string `json:"path" jsonschema:"title=Path,description=Dotted path of the sha256 inside the attestor predicate (e.g. program.digest.sha256)"`
	// Collection is the name of the collection that must have produced it:
	// the producing build's step name.
	Collection string `json:"collection" jsonschema:"title=Collection,description=Name of the build collection that must have produced the digest"`
	// Product is the product path the digest must be recorded under in that
	// collection's signed products. Another product with the same digest
	// does not count.
	Product string `json:"product" jsonschema:"title=Product,description=Product path the digest must be recorded under in the build's signed products"`
}

// MainReachability answers whether commit is reachable from the repository's
// main as the caller itself holds it. An error is a refusal to answer.
type MainReachability func(ctx context.Context, commit string) (bool, error)

// WithReachableFromMain supplies the main-reachability answer a SubjectFrom
// external requires of every candidate build. A verify without it refuses any
// policy with a SubjectFrom external (ErrEvidenceUnavailable): the check is
// never skipped.
func WithReachableFromMain(f MainReachability) VerifyOption {
	return func(vo *verifyOptions) { vo.reachableFromMain = f }
}

// SubjectFromAdmission records which candidate admitted which collection.
type SubjectFromAdmission struct {
	// Collection is the reference of the step's passed collection.
	Collection string `json:"collection"`
	// Subject is the sha256 read from it.
	Subject string `json:"subject"`
	// Candidate is the reference of the build collection that admitted it.
	Candidate string `json:"candidate"`
	// Commit is the build's commit, which the caller answered reachable from main.
	Commit string `json:"commit"`
}

// ErrSubjectFromUnmatched rejects a collection whose recorded digest no
// candidate admitted.
type ErrSubjectFromUnmatched struct {
	External string
	Step     string
	Subject  string
	Reasons  []string
}

const maxSubjectFromReasons = 5

func (e ErrSubjectFromUnmatched) Error() string {
	msg := fmt.Sprintf("external attestation %q: no admitted build produced the sha256 %q this %s collection recorded", e.External, e.Subject, e.Step)
	if len(e.Reasons) == 0 {
		return msg + " (no candidate found)"
	}
	return msg + ": " + strings.Join(e.Reasons, "; ")
}

var (
	subjectFromDigestRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	subjectFromCommitRe = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
)

const subjectFromGitType = "https://aflock.ai/attestations/git/v0.1"

// hasSubjectFrom reports whether any external is keyed by evidence.
func (p Policy) hasSubjectFrom() bool {
	for _, ext := range p.ExternalAttestations {
		if ext.SubjectFrom != nil {
			return true
		}
	}
	return false
}

// validateSubjectFrom refuses a SubjectFrom external the engine cannot judge
// per collection: one a step reads through externalFrom (its candidates are
// per collection, there is no one result to hand a step), one with a
// commitSubject or the nested fields, one that is optional or asks AI
// policies, one not of an attestation-collection type, an unknown step or
// attestor, a path that is not dotted, and a step another step reads through
// attestationsFrom or artifactsFrom (that step would be judged on collections
// this external later drops).
func (p Policy) validateSubjectFrom() error { //nolint:gocognit,gocyclo // one refusal per malformed shape; the list is the specification
	for _, name := range sortedNames(p.ExternalAttestations) {
		ext := p.ExternalAttestations[name]
		sf := ext.SubjectFrom
		if sf == nil {
			continue
		}
		bad := func(format string, args ...any) error {
			return fmt.Errorf("external attestation %q: subjectFrom: %s", name, fmt.Sprintf(format, args...))
		}
		switch {
		case !ext.Required:
			return bad("the external must be required")
		case ext.CommitSubject != "":
			return bad("commitSubject does not apply: the build is about a main commit, not the verified one")
		case ext.ChildPolicyDigest != "" || ext.TimestampConstraint != nil:
			return bad("childPolicyDigest and timestampConstraint do not apply")
		case len(ext.AiPolicies) > 0:
			return bad("AI policies are not supported")
		case !attestation.IsCollectionType(ext.PredicateType):
			return bad("predicateType %s is not an attestation collection", ext.PredicateType)
		case sf.Collection == "" || sf.Product == "":
			return bad("collection and product must be set")
		}
		step, ok := p.Steps[sf.Step]
		if !ok {
			return bad("unknown step %q", sf.Step)
		}
		if !slices.ContainsFunc(step.Attestations, func(a Attestation) bool {
			return attestation.ResolveLegacyType(a.Type) == attestation.ResolveLegacyType(sf.Attestation)
		}) {
			return bad("step %q does not require attestation %q", sf.Step, sf.Attestation)
		}
		segs := strings.Split(sf.Path, ".")
		if len(segs) < 2 || slices.Contains(segs, "") {
			return bad("path %q must be a dotted path of at least two keys", sf.Path)
		}
		for _, other := range p.sortedStepNames() {
			s := p.Steps[other]
			if slices.Contains(s.ExternalFrom, name) {
				return bad("step %q reads it through externalFrom; a subjectFrom external is decided per collection of %q", other, sf.Step)
			}
			if slices.Contains(s.AttestationsFrom, sf.Step) || slices.Contains(s.ArtifactsFrom, sf.Step) {
				return bad("step %q reads %q, whose collections this external may drop after that step is judged", other, sf.Step)
			}
		}
	}
	return nil
}

// subjectFromCandidates is the answer for one key: the candidates that
// admitted it and every refusal, in reference order.
type subjectFromCandidates struct {
	passed   []PassedExternal
	commits  []string
	rejected []RejectedExternal
}

// applySubjectFrom holds every passed collection of each SubjectFrom
// external's step to that external, after the steps were verified, and
// records the external's result. A source or reachability error is returned
// wrapped in ErrEvidenceUnavailable: a refusal to answer, never a rejection.
func (p Policy) applySubjectFrom(ctx context.Context, vo *verifyOptions, trustBundles map[string]TrustBundle, steps map[string]StepResult, externals map[string]ExternalResult) error {
	for _, name := range sortedNames(p.ExternalAttestations) {
		ext := p.ExternalAttestations[name]
		if ext.SubjectFrom == nil {
			continue
		}
		sr, ok := steps[ext.SubjectFrom.Step]
		if !ok {
			// The class scope dropped the step: nothing to hold to it.
			externals[name] = ExternalResult{Name: name, Skipped: true}
			continue
		}
		if vo.reachableFromMain == nil {
			return fmt.Errorf("%w: external attestation %q: this verify has no answer for whether a build's commit is reachable from main, so its subjectFrom cannot be decided", ErrEvidenceUnavailable, name)
		}
		er, err := p.holdToSubjectFrom(ctx, vo, trustBundles, name, ext, &sr)
		if err != nil {
			return err
		}
		steps[ext.SubjectFrom.Step] = sr
		externals[name] = er
	}
	return nil
}

// holdToSubjectFrom keeps in sr.Passed only the collections whose own key has
// an admitted candidate, moving the rest to sr.Rejected, and returns the
// external's result. Candidates are searched once per distinct key.
func (p Policy) holdToSubjectFrom(ctx context.Context, vo *verifyOptions, trustBundles map[string]TrustBundle, name string, ext ExternalAttestation, sr *StepResult) (ExternalResult, error) {
	sf := ext.SubjectFrom
	er := ExternalResult{Name: name}
	answers := map[string]subjectFromCandidates{}
	seen := map[string]struct{}{}
	unmatched := func(pc PassedCollection, key string, reasons []string) {
		sr.Rejected = append(sr.Rejected, RejectedCollection{Collection: compactRejected(pc.Collection),
			Reason: ErrSubjectFromUnmatched{External: name, Step: sf.Step, Subject: key, Reasons: reasons}})
	}
	kept := make([]PassedCollection, 0, len(sr.Passed))
	for _, pc := range sr.Passed {
		key, err := subjectFromKey(pc, *sf)
		if err != nil {
			unmatched(pc, key, []string{err.Error()})
			continue
		}
		ans, ok := answers[key]
		if !ok {
			if ans, err = p.subjectFromSearch(ctx, vo, trustBundles, name, ext, key); err != nil {
				return er, err
			}
			answers[key] = ans
			er.Passed = appendNewExternals(er.Passed, ans.passed, seen, func(e PassedExternal) string { return "p:" + e.Envelope.Reference })
			er.Rejected = appendNewExternals(er.Rejected, ans.rejected, seen, func(e RejectedExternal) string { return "r:" + e.Envelope.Reference })
		}
		if len(ans.passed) == 0 {
			unmatched(pc, key, subjectFromReasons(ans.rejected))
			continue
		}
		kept = append(kept, pc)
		er.Admitted = append(er.Admitted, SubjectFromAdmission{Collection: pc.Collection.Reference, Subject: key,
			Candidate: ans.passed[0].Envelope.Reference, Commit: ans.commits[0]})
	}
	sr.Passed = kept
	return er, nil
}

// appendNewExternals appends the entries of add whose key is not in seen.
func appendNewExternals[T any](dst, add []T, seen map[string]struct{}, key func(T) string) []T {
	for _, e := range add {
		k := key(e)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		dst = append(dst, e)
	}
	return dst
}

// subjectFromReasons renders at most maxSubjectFromReasons refusals.
func subjectFromReasons(rejected []RejectedExternal) []string {
	reasons := make([]string, 0, maxSubjectFromReasons+1)
	for i, r := range rejected {
		if i == maxSubjectFromReasons {
			return append(reasons, fmt.Sprintf("and %d more", len(rejected)-i))
		}
		reasons = append(reasons, fmt.Sprintf("%s: %v", r.Envelope.Reference, r.Reason))
	}
	return reasons
}

// subjectFromKey reads the sha256 at sf.Path in pc's one sf.Attestation.
func subjectFromKey(pc PassedCollection, sf SubjectFrom) (string, error) {
	coll, err := pc.hydratedCollection()
	if err != nil {
		return "", err
	}
	var found []attestation.Attestor
	for _, a := range coll.Attestations {
		if attestation.ResolveLegacyType(a.Type) == attestation.ResolveLegacyType(sf.Attestation) {
			found = append(found, a.Attestation)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("the collection carries %d %s attestations, want exactly one", len(found), sf.Attestation)
	}
	body, err := json.Marshal(found[0])
	if err != nil {
		return "", fmt.Errorf("read %s: %w", sf.Attestation, err)
	}
	v, ok := jsonPath(body, strings.Split(sf.Path, "."))
	if !ok {
		return "", fmt.Errorf("%s records no string at %s", sf.Attestation, sf.Path)
	}
	if !subjectFromDigestRe.MatchString(v) {
		return "", fmt.Errorf("%s %s is not 64 lower-case hex", sf.Attestation, sf.Path)
	}
	return v, nil
}

// jsonPath reads the string at keys, exact key match at every level.
func jsonPath(body []byte, keys []string) (string, bool) {
	cur := json.RawMessage(body)
	for _, k := range keys {
		var obj map[string]json.RawMessage
		if json.Unmarshal(cur, &obj) != nil {
			return "", false
		}
		next, ok := obj[k]
		if !ok {
			return "", false
		}
		cur = next
	}
	var s string
	if json.Unmarshal(cur, &s) != nil {
		return "", false
	}
	return s, true
}

// subjectFromSearch finds the builds that produced key as sf.Product and
// judges each: signed, named sf.Collection, of the external's type, signed by
// a functionary, carrying key as the digest of sf.Product, passing the
// external's rego, and built from a commit the caller answers reachable from
// main.
func (p Policy) subjectFromSearch(ctx context.Context, vo *verifyOptions, trustBundles map[string]TrustBundle, name string, ext ExternalAttestation, key string) (subjectFromCandidates, error) { //nolint:gocognit,gocyclo,funlen // one rejection per check, in order
	sf := ext.SubjectFrom
	var out subjectFromCandidates
	finder, ok := vo.verifiedSource.(source.ProducerSubjectFinder)
	if !ok {
		return out, fmt.Errorf("%w: external attestation %q: the evidence source cannot look up which build produced a file", ErrEvidenceUnavailable, name)
	}
	seeds, err := finder.ProducerSubjects(ctx, sf.Collection, []source.ProducerLeaf{{Path: sf.Product, SHA256: key}})
	if err != nil {
		return out, fmt.Errorf("%w: external attestation %q: producer lookup for %s: %w", ErrEvidenceUnavailable, name, key, err)
	}
	if len(seeds) == 0 {
		return out, nil
	}
	cands, err := vo.verifiedSource.Search(ctx, sf.Collection, seeds, nil)
	if err != nil {
		return out, fmt.Errorf("%w: external attestation %q: search %s: %w", ErrEvidenceUnavailable, name, sf.Collection, err)
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].Reference < cands[j].Reference })
	types := externalPredicateTypes(ext.PredicateType)
	for _, c := range cands {
		env := source.StatementEnvelope{Envelope: c.Envelope, Statement: c.Statement, Reference: c.Reference, Verifiers: c.Verifiers}
		reject := func(err error) { out.rejected = append(out.rejected, RejectedExternal{Envelope: env, Reason: err}) }
		if len(c.Errors) > 0 || len(c.Verifiers) == 0 {
			reject(fmt.Errorf("the envelope did not verify: %w", errors.Join(append(c.Errors, errors.New("no verifier passed"))...)))
			continue
		}
		if c.Collection.Name != sf.Collection {
			reject(fmt.Errorf("the signed collection is named %q, not %q", c.Collection.Name, sf.Collection))
			continue
		}
		if !slices.Contains(types, c.Statement.PredicateType) {
			reject(fmt.Errorf("the signed predicateType %s is not %s", c.Statement.PredicateType, ext.PredicateType))
			continue
		}
		var valid []cryptoutil.Verifier
		var causes []error
		for _, v := range c.Verifiers {
			for _, f := range ext.Functionaries {
				if err := f.Validate(v, trustBundles); err != nil {
					causes = append(causes, err)
					continue
				}
				// Once per verifier, however many functionaries admit it.
				valid = append(valid, v)
				break
			}
		}
		if len(valid) == 0 {
			reject(ErrNoFunctionaryMatched{External: name, Causes: causes})
			continue
		}
		coll := c.Collection
		if err := subjectFromProduct(&coll, vo, sf.Product, key); err != nil {
			if errors.Is(err, attestation.ErrInventoryNotResolved) {
				// The signed build names a product list the lookup could not
				// return: unread evidence, not a rejection.
				return out, fmt.Errorf("%w: external attestation %q: %s: %w", ErrEvidenceUnavailable, name, c.Reference, err)
			}
			reject(err)
			continue
		}
		commit, err := subjectFromCommit(coll)
		if err != nil {
			reject(err)
			continue
		}
		predicate, err := signedPredicate(c.Envelope.Payload)
		if err != nil {
			reject(err)
			continue
		}
		if err := EvaluateRegoPolicyForPredicateType(attestation.NewRawAttestation(c.Statement.PredicateType, predicate), c.Statement.PredicateType, ext.RegoPolicies, externalSignerContext(ext, valid)); err != nil {
			reject(err)
			continue
		}
		reachable, err := vo.reachableFromMain(ctx, commit)
		if err != nil {
			return out, fmt.Errorf("%w: external attestation %q: is %s reachable from main: %w", ErrEvidenceUnavailable, name, commit, err)
		}
		if !reachable {
			reject(fmt.Errorf("the build's commit %s is not reachable from main", commit))
			continue
		}
		out.passed = append(out.passed, PassedExternal{Envelope: env})
		out.commits = append(out.commits, commit)
	}
	return out, nil
}

// subjectFromProduct requires coll's signed products to record key under
// product, and no other digest there. Inline leaves must rebuild to their
// signed roots and a detached inventory must resolve against its reference,
// as for an artifactsFrom producer (chain_reach.go).
func subjectFromProduct(coll *attestation.Collection, vo *verifyOptions, product, key string) error {
	if err := coll.VerifyInlineLeaves(); err != nil {
		return fmt.Errorf("the build's product leaves do not rebuild to its signed root: %w", err)
	}
	if err := coll.ResolveInventories(inventoryLookup(vo), "product"); err != nil {
		return fmt.Errorf("the build's product inventory does not resolve: %w", err)
	}
	digests := map[string]struct{}{}
	for _, a := range coll.Attestations {
		pr, ok := a.Attestation.(attestation.Producer)
		if !ok {
			continue
		}
		if got, ok := pr.Products()[product]; ok {
			digests[strings.ToLower(got.Digest[cryptoutil.DigestValue{Hash: crypto.SHA256}])] = struct{}{}
		}
	}
	if _, ok := digests[key]; !ok || len(digests) != 1 {
		return fmt.Errorf("the build's signed products do not record %s as exactly %s", product, key)
	}
	return nil
}

// subjectFromCommit reads the commit of coll's one git attestation.
func subjectFromCommit(coll attestation.Collection) (string, error) {
	var commits []string
	for _, a := range coll.Attestations {
		if attestation.ResolveLegacyType(a.Type) != subjectFromGitType {
			continue
		}
		body, err := json.Marshal(a.Attestation)
		if err != nil {
			return "", fmt.Errorf("read the build's git attestation: %w", err)
		}
		c, _ := jsonPath(body, []string{"commithash"})
		commits = append(commits, c)
	}
	if len(commits) != 1 || !subjectFromCommitRe.MatchString(commits[0]) {
		return "", fmt.Errorf("the build does not record exactly one git commit")
	}
	return commits[0], nil
}

// signedPredicate is the predicate of the signed statement bytes.
func signedPredicate(payload []byte) (json.RawMessage, error) {
	var stmt intoto.Statement
	if err := json.Unmarshal(payload, &stmt); err != nil || len(stmt.Predicate) == 0 {
		return nil, fmt.Errorf("the build's signed statement does not decode")
	}
	return stmt.Predicate, nil
}
