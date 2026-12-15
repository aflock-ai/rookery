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
	"github.com/aflock-ai/rookery/attestation/fileinventory"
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
// +kubebuilder:object:generate=true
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
	// ServedMain, when set, names where each collection of Step records the
	// main it was built or scanned against. The verifier answers whether that
	// commit is a main it holds (WithServedMain), and the external's rego
	// reads the answer as input.servedMain {main, served}.
	ServedMain *EvidencePath `json:"servedMain,omitempty" jsonschema:"title=Served Main,description=Where each collection of the step records the main it ran against; the verifier's answer reaches the rego as input.servedMain"`
}

// EvidencePath is a dotted path inside one attestor of a collection.
// +kubebuilder:object:generate=true
type EvidencePath struct {
	Attestation string `json:"attestation" jsonschema:"title=Attestation,description=Attestor type in the step's collection"`
	Path        string `json:"path" jsonschema:"title=Path,description=Dotted path of a string inside that attestor's predicate"`
}

// ServedMain answers whether sha is a main the verifier itself holds or served.
// An error is a refusal to answer.
type ServedMain func(ctx context.Context, sha string) (bool, error)

// WithServedMain supplies the answer a SubjectFrom external with servedMain
// requires. A verify without it refuses such a policy (ErrEvidenceUnavailable).
func WithServedMain(f ServedMain) VerifyOption {
	return func(vo *verifyOptions) { vo.servedMain = f }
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
	// mergeBase first: it refuses its own combination with subjectFrom by name.
	if err := p.validateMergeBase(); err != nil {
		return err
	}
	if err := p.validateDiffIdentity(); err != nil {
		return err
	}
	if err := p.EvidenceCarry.Validate(); err != nil {
		return err
	}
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
		if !stepRequires(step, sf.Attestation) {
			return bad("step %q does not require attestation %q", sf.Step, sf.Attestation)
		}
		if !dottedPath(sf.Path) {
			return bad("path %q must be a dotted path of at least two keys", sf.Path)
		}
		if sm := sf.ServedMain; sm != nil {
			switch {
			case !dottedPath(sm.Path):
				return bad("servedMain path %q must be a dotted path of at least two keys", sm.Path)
			case !stepRequires(step, sm.Attestation):
				return bad("step %q does not require servedMain attestation %q", sf.Step, sm.Attestation)
			case len(ext.RegoPolicies) == 0:
				return bad("servedMain is read only by the external's rego, and it has none")
			}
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

// dottedPath reports a path of at least two non-empty keys.
func dottedPath(path string) bool {
	segs := strings.Split(path, ".")
	return len(segs) >= 2 && !slices.Contains(segs, "")
}

// stepRequires reports whether step requires an attestation of typ.
func stepRequires(step Step, typ string) bool {
	return slices.ContainsFunc(step.Attestations, func(a Attestation) bool {
		return attestation.ResolveLegacyType(a.Type) == attestation.ResolveLegacyType(typ)
	})
}

// sfBuildCandidate is a build that passed every check that does not depend on the
// collection it is asked about: verified, named, typed, signed by a
// functionary, recording the key as its product, with one commit.
type sfBuildCandidate struct {
	env       source.StatementEnvelope
	commit    string
	predicate json.RawMessage
	signers   []cryptoutil.Verifier
}

// sfStatic is the answer for one key: the candidates that passed the checks
// sfBuildCandidate names, and every refusal, in reference order.
type sfStatic struct {
	cands    []sfBuildCandidate
	rejected []RejectedExternal
}

// sfOutcome is one external's decision over its step's collections, by
// collection reference.
type sfOutcome struct {
	step     string
	admitted map[string]SubjectFromAdmission
	builds   map[string][]PassedExternal
	reasons  map[string]error
	rejected []RejectedExternal
}

// applySubjectFrom holds every passed collection of each SubjectFrom
// external's step to that external, after the steps were verified, and
// records the external's result. Every external judges the collections as the
// steps left them and a collection stays passed only if every external on its
// step admitted it, so the result does not depend on the order externals are
// named in. A source, reachability or rego-deadline error is returned: a
// refusal to answer, never a rejection.
func (p Policy) applySubjectFrom(ctx context.Context, vo *verifyOptions, trustBundles map[string]TrustBundle, steps map[string]StepResult, externals map[string]ExternalResult) error {
	original := map[string][]PassedCollection{}
	outcomes := map[string]sfOutcome{}
	reach := sfAnswers{reachable: map[string]bool{}, served: map[string]bool{}}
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
		if ext.SubjectFrom.ServedMain != nil && vo.servedMain == nil {
			return fmt.Errorf("%w: external attestation %q: this verify has no answer for which mains it served, so its servedMain cannot be decided", ErrEvidenceUnavailable, name)
		}
		if _, seen := original[ext.SubjectFrom.Step]; !seen {
			original[ext.SubjectFrom.Step] = sr.Passed
		}
		out, err := p.judgeSubjectFrom(ctx, vo, trustBundles, name, ext, original[ext.SubjectFrom.Step], reach)
		if err != nil {
			return err
		}
		outcomes[name] = out
	}
	for step, passed := range original {
		steps[step] = keepAdmittedByAll(steps[step], step, passed, outcomes)
	}
	for name, out := range outcomes {
		er := ExternalResult{Name: name, Rejected: out.rejected}
		seen := map[string]struct{}{}
		for _, pc := range steps[out.step].Passed {
			ref := pc.Collection.Reference
			er.Admitted = append(er.Admitted, out.admitted[ref])
			er.Passed = appendNewExternals(er.Passed, out.builds[ref], seen, func(e PassedExternal) string { return e.Envelope.Reference })
		}
		externals[name] = er
	}
	return nil
}

// keepAdmittedByAll keeps in sr.Passed the collections of passed that every
// outcome on step admitted, and rejects the rest with each refusing
// external's reason, in external-name order.
func keepAdmittedByAll(sr StepResult, step string, passed []PassedCollection, outcomes map[string]sfOutcome) StepResult {
	kept := make([]PassedCollection, 0, len(passed))
	for _, pc := range passed {
		var reasons []error
		for _, name := range sortedNames(outcomes) {
			out := outcomes[name]
			if _, ok := out.admitted[pc.Collection.Reference]; out.step == step && !ok {
				reasons = append(reasons, out.reasons[pc.Collection.Reference])
			}
		}
		switch len(reasons) {
		case 0:
			kept = append(kept, pc)
		case 1:
			sr.Rejected = append(sr.Rejected, RejectedCollection{Collection: compactRejected(pc.Collection), Reason: reasons[0]})
		default:
			sr.Rejected = append(sr.Rejected, RejectedCollection{Collection: compactRejected(pc.Collection), Reason: errors.Join(reasons...)})
		}
	}
	sr.Passed = kept
	return sr
}

// sfAnswers caches the verifier's answers within one verify, by commit.
type sfAnswers struct {
	reachable map[string]bool
	served    map[string]bool
}

// judgeSubjectFrom decides each of passed against one external. Candidates
// are searched once per distinct key; the external's rego runs once per
// (collection, candidate) pair, with the collection as input.collection, and
// reachability is asked once per commit (reach).
func (p Policy) judgeSubjectFrom(ctx context.Context, vo *verifyOptions, trustBundles map[string]TrustBundle, name string, ext ExternalAttestation, passed []PassedCollection, reach sfAnswers) (sfOutcome, error) {
	sf := ext.SubjectFrom
	out := sfOutcome{step: sf.Step, admitted: map[string]SubjectFromAdmission{}, builds: map[string][]PassedExternal{}, reasons: map[string]error{}}
	statics := map[string]sfStatic{}
	seen := map[string]struct{}{}
	unmatched := func(key string, reasons []string) error {
		return ErrSubjectFromUnmatched{External: name, Step: sf.Step, Subject: key, Reasons: reasons}
	}
	for _, pc := range passed {
		ref := pc.Collection.Reference
		key, err := subjectFromKey(pc, *sf)
		if err != nil {
			out.reasons[ref] = unmatched(key, []string{err.Error()})
			continue
		}
		st, ok := statics[key]
		if !ok {
			if st, err = p.subjectFromSearch(ctx, vo, trustBundles, name, ext, key); err != nil {
				return out, err
			}
			statics[key] = st
		}
		if len(st.cands) == 0 {
			// No build is left to ask about this collection: nothing the
			// verifier answers could admit it, so it is not asked.
			out.reasons[ref] = unmatched(key, subjectFromReasons(st.rejected))
			continue
		}
		input, why, err := subjectFromRegoContext(ctx, vo, ext, pc, reach)
		if err != nil {
			return out, fmt.Errorf("external attestation %q: %w", name, err)
		}
		if why != "" {
			out.reasons[ref] = unmatched(key, []string{why})
			continue
		}
		admitting, refused, err := p.admittingCandidates(ctx, vo, ext, ref, st, input, reach)
		if err != nil {
			return out, fmt.Errorf("external attestation %q: %w", name, err)
		}
		// Every refusal is kept, the per-collection ones keyed by what they
		// refused, so the result names each build and why it did not count.
		out.rejected = appendNewExternals(out.rejected, refused, seen, func(e RejectedExternal) string {
			return e.Envelope.Reference + "\x00" + fmt.Sprint(e.Reason)
		})
		if len(admitting) == 0 {
			out.reasons[ref] = unmatched(key, subjectFromReasons(refused))
			continue
		}
		first := admitting[0]
		out.admitted[ref] = SubjectFromAdmission{Collection: ref, Subject: key, Candidate: first.env.Reference, Commit: first.commit}
		for _, c := range admitting {
			out.builds[ref] = append(out.builds[ref], PassedExternal{Envelope: c.env})
		}
	}
	return out, nil
}

// admittingCandidates asks every candidate of st about one collection (every
// one, so a refusal is never hidden behind an earlier admission) and returns
// those that admit it, in reference order, with every refusal including st's
// own.
func (p Policy) admittingCandidates(ctx context.Context, vo *verifyOptions, ext ExternalAttestation, ref string, st sfStatic, input map[string]interface{}, reach sfAnswers) ([]sfBuildCandidate, []RejectedExternal, error) {
	refused := append([]RejectedExternal(nil), st.rejected...)
	var admitting []sfBuildCandidate
	for _, c := range st.cands {
		rejection, err := p.subjectFromAdmits(ctx, vo, ext, c, input, reach)
		if err != nil {
			return nil, nil, err
		}
		if rejection != nil {
			// Named with the collection: one build can admit one scan and not another.
			refused = append(refused, RejectedExternal{Envelope: c.env, Reason: fmt.Errorf("for collection %s: %w", ref, rejection)})
			continue
		}
		admitting = append(admitting, c)
	}
	return admitting, refused, nil
}

// subjectFromAdmits runs the checks that depend on the collection: the
// external's rego with the collection as input.collection, then reachability
// of the build's commit. It returns the candidate's rejection, or an error
// for a question it could not answer (a rego deadline, a reachability error).
func (p Policy) subjectFromAdmits(ctx context.Context, vo *verifyOptions, ext ExternalAttestation, c sfBuildCandidate, input map[string]interface{}, reach sfAnswers) (rejection, refusal error) {
	regoInput := externalSignerContext(ext, c.signers, nil)
	if regoInput == nil {
		regoInput = map[string]interface{}{}
	}
	for k, v := range input {
		regoInput[k] = v
	}
	typ := c.env.Statement.PredicateType
	if err := EvaluateRegoPolicyForPredicateType(attestation.NewRawAttestation(typ, c.predicate), typ, ext.RegoPolicies, regoInput); err != nil {
		if evaluationRefusal(err) != nil {
			return nil, err
		}
		return err, nil
	}
	ok, known := reach.reachable[c.commit]
	if !known {
		var err error
		if ok, err = vo.reachableFromMain(ctx, c.commit); err != nil {
			return nil, fmt.Errorf("%w: is %s reachable from main: %w", ErrEvidenceUnavailable, c.commit, err)
		}
		reach.reachable[c.commit] = ok
	}
	if !ok {
		return fmt.Errorf("the build's commit %s is not reachable from main", c.commit), nil
	}
	return nil, nil
}

// subjectFromRegoContext is what the external's rego reads besides the build:
// the collection as input.collection and, with servedMain, the verifier's
// answer as input.servedMain. With no rego nothing reads it and the verifier
// is not asked. why names a collection that cannot be handed to the rego; an error
// is a question the verifier could not answer.
func subjectFromRegoContext(ctx context.Context, vo *verifyOptions, ext ExternalAttestation, pc PassedCollection, reach sfAnswers) (input map[string]interface{}, why string, err error) {
	// Every collection is held to the ambiguity refusal, read by a rego or not.
	entry, _, ambiguous, skip := passedCollectionContext(pc, map[string]interface{}{}, ext.SubjectFrom.Step, nil)
	if skip || ambiguous != nil {
		return nil, fmt.Sprintf("the collection cannot be given to the external's rego: %v", ambiguous), nil
	}
	if len(ext.RegoPolicies) == 0 {
		return nil, "", nil
	}
	input = map[string]interface{}{subjectFromCollectionKey: entry}
	sm := ext.SubjectFrom.ServedMain
	if sm == nil {
		return input, "", nil
	}
	sha, _ := collectionString(pc, sm.Attestation, sm.Path)
	served := false
	if subjectFromCommitRe.MatchString(sha) {
		var known bool
		if served, known = reach.served[sha]; !known {
			if served, err = vo.servedMain(ctx, sha); err != nil {
				return nil, "", fmt.Errorf("%w: is %s a main the verifier served: %w", ErrEvidenceUnavailable, sha, err)
			}
			reach.served[sha] = served
		}
	}
	// A malformed or absent main is answered not served; the rego decides.
	input[servedMainContextKey] = map[string]interface{}{"main": sha, "served": served}
	return input, "", nil
}

// subjectFromCollectionKey is where a SubjectFrom external's rego reads the
// collection it is asked about: one input.steps.<step>.collections entry,
// {attestations, name, reference, tsaTime, signers}.
const subjectFromCollectionKey = currentCollectionContextKey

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
	v, err := collectionString(pc, sf.Attestation, sf.Path)
	if err != nil {
		return "", err
	}
	if !subjectFromDigestRe.MatchString(v) {
		return "", fmt.Errorf("%s %s is not 64 lower-case hex", sf.Attestation, sf.Path)
	}
	return v, nil
}

// collectionString reads the string at path in pc's one attestor of typ.
func collectionString(pc PassedCollection, typ, path string) (string, error) {
	coll, err := pc.hydratedCollection()
	if err != nil {
		return "", err
	}
	var found []attestation.Attestor
	for _, a := range coll.Attestations {
		if attestation.ResolveLegacyType(a.Type) == attestation.ResolveLegacyType(typ) {
			found = append(found, a.Attestation)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("the collection carries %d %s attestations, want exactly one", len(found), typ)
	}
	body, err := json.Marshal(found[0])
	if err != nil {
		return "", fmt.Errorf("read %s: %w", typ, err)
	}
	v, ok := jsonPath(body, strings.Split(path, "."))
	if !ok {
		return "", fmt.Errorf("%s records no string at %s", typ, path)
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

// subjectFromSearch finds the builds that produced key as sf.Product and runs
// the checks that do not depend on the collection: signed, named
// sf.Collection, of the external's type, signed by a functionary, carrying
// key as the digest of sf.Product, with one commit.
func (p Policy) subjectFromSearch(ctx context.Context, vo *verifyOptions, trustBundles map[string]TrustBundle, name string, ext ExternalAttestation, key string) (sfStatic, error) { //nolint:gocognit,gocyclo,funlen // one rejection per check, in order
	sf := ext.SubjectFrom
	var out sfStatic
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
			// Once per verifier, however many functionaries admit it.
			if errs := admitExternalSigner(ext.PredicateType, ext.Functionaries, v, trustBundles); len(errs) > 0 {
				causes = append(causes, errs...)
				continue
			}
			valid = append(valid, v)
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
		// The algorithm cutoff decides the matched signers last, once the
		// build is known to have produced the requested product, so a build
		// that is not a candidate never has its records read (#25825).
		valid, _, refused := vo.cutoff.admitSigners(ctx, valid, nil, c.Stored)
		if len(valid) == 0 {
			reject(refused)
			continue
		}
		out.cands = append(out.cands, sfBuildCandidate{env: env, commit: commit, predicate: predicate, signers: valid})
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
	for _, a := range coll.Attestations {
		// A build that chose not to publish its product list never will:
		// that is a rejection, where a list it published but the lookup
		// could not return is a refusal (the caller's ErrInventoryNotResolved).
		if r, ok := a.Attestation.(attestation.InventoryReporter); ok {
			if ref := r.InventoryReference(); ref != nil && ref.Kind == string(attestation.ProductRunType) && ref.State == fileinventory.StateOmitted {
				return fmt.Errorf("the build omitted its product list")
			}
		}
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
