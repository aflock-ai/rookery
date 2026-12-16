// Copyright 2026 The Archivista Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package policy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
)

// filterHubOnlyPassed applies the subject fan-out guard (see
// WithMaxSubjectFanout). Verification is anchored to the subject closure the
// workflow was dispatched for; its expected evidence set is on the order of
// ten attestations per commit. HUB digests — shared base-image layers, runner
// images, toolchain blobs — sit inside that closure too, and every other build
// in the tenant attests them, so an unguarded search admits the whole corpus
// into one verify.
//
// A closure digest named by more than maxFanout of THESE candidates is a hub.
// A candidate is admitted iff it intersects the closure on at least one
// NON-hub digest; candidates connected only through hubs are returned as
// rejections (visible in step results, never silently dropped).
//
// AUTHORIZATION IS THE CALLER'S PRECONDITION, and it is load-bearing. This
// operates on the step's FUNCTIONARY-AUTHORIZED collections only — the output
// of checkFunctionaries — so only evidence the policy authorizes FOR THIS STEP
// can classify a digest as a hub. Weaker bars are exploitable:
//
//   - Counting all candidates lets anyone who can upload an envelope naming a
//     victim's digest publish maxFanout+1 of them and suppress the victim's
//     genuine evidence.
//   - Counting merely crypto-valid candidates still lets a functionary of a
//     DIFFERENT step do it, since the policy trusts that key — privilege
//     escalation across steps.
//
// Either way the guard would become a denial-of-verification primitive, so
// hub classification rests only on evidence already authorized for this step.
//
// SOUNDNESS: this runs before the step gate's attestation checks and only ever
// removes candidates. Admitted candidates keep their verification results and
// still face the gate, so the guard can cause a false REJECT but never a false
// PASS. The closure is the caller's seed set: relationship edges (BackRefs) are
// not followed, so nothing else ever joins it.
//
// BOUND-COMMIT EXEMPTION. boundCommit is the verify's commit binding (empty
// when unbound). A closure digest equal to it is never a hub. With edges no
// longer followed, a commit-seeded verify reaches its evidence only through
// that one digest, and a commit re-run or re-released many times legitimately
// carries more collections per step than the limit (measured on prod: up to 37
// source-git collections for one commit). The exemption only admits candidates
// to the gate: every one of them must still pass the commit binding there, so
// a collection whose git commithash is another commit is rejected and the
// exemption cannot admit another build's evidence.
//
// A candidate with NO closure intersection is rejected (fail closed): with the
// guard active, an unmatched candidate is by definition outside the dispatch
// subject's closure. An empty closure disables the guard for that search
// (subject-agnostic whole-policy walks).
func filterHubOnlyPassed(passed []PassedCollection, closure []string, maxFanout int, boundCommit string, required []string) (admitted []PassedCollection, rejected []RejectedCollection) {
	if maxFanout <= 0 || len(closure) == 0 || len(passed) == 0 {
		return passed, nil
	}

	admittingDigests, fanout := closureIntersections(passed, closure, required)

	hubs := make(map[string]struct{})
	for d, n := range fanout {
		if n > maxFanout && !isBoundCommitDigest(d, boundCommit) {
			hubs[d] = struct{}{}
		}
	}

	admitted = make([]PassedCollection, 0, len(passed))
	for i, pc := range passed {
		nonHub, hubOnly := classifyAdmission(admittingDigests[i], hubs)
		if nonHub {
			admitted = append(admitted, pc)
			continue
		}
		rejected = append(rejected, RejectedCollection{
			Collection: compactHubReject(pc.Collection),
			Reason:     hubRejectReason(hubOnly, maxFanout),
		})
	}
	return admitted, rejected
}

// closureIntersections is pass 1 of the guard: for each authorized candidate,
// the set of its (matchable) subject digests that intersect the closure, plus
// the per-digest fan-out across the authorized candidates that carry every
// required type (carriesRequiredTypes).
func closureIntersections(passed []PassedCollection, closure []string, required []string) ([]map[string]struct{}, map[string]int) {
	closureSet := make(map[string]struct{}, len(closure))
	for _, d := range closure {
		closureSet[cryptoutil.NormalizeSubjectSeed(d)] = struct{}{}
	}

	admittingDigests := make([]map[string]struct{}, len(passed))
	fanout := make(map[string]int)
	for i, pc := range passed {
		ds := closureIntersectOne(pc.Collection.CollectionEnvelope, closureSet)
		admittingDigests[i] = ds
		if !carriesRequiredTypes(pc.Collection.Collection, required) {
			continue
		}
		for d := range ds {
			fanout[d]++
		}
	}
	return admittingDigests, fanout
}

// stepRequiredTypes is the step's required attestation types, the list the
// engine also hands the source's Search.
func stepRequiredTypes(s Step) []string {
	out := make([]string, 0, len(s.Attestations))
	for _, a := range s.Attestations {
		out = append(out, a.Type)
	}
	return out
}

// carriesRequiredTypes reports whether a candidate carries every required
// type, each attestor filed under every attestation.EquivalentTypes spelling
// of its type exactly as the gate files it (step.go) and MemorySource indexes
// it.
//
// SOURCE INDEPENDENCE. Only such a candidate is counted towards a hub. One
// that lacks a required type can never pass the gate, and a source that
// pre-filters by type (MemorySource; Search is handed the step's types) never
// returns it. Counting it would make the guard's verdict depend on whether the
// source filters: the same evidence would pass through a filtering source and
// fail through one that does not. The engine applies the filter itself so the
// verdict is the filtered one either way. An uncounted candidate is still
// classified against the hubs; whatever the classification, the gate refuses
// it.
func carriesRequiredTypes(c attestation.Collection, required []string) bool {
	if len(required) == 0 {
		return true
	}
	have := make(map[string]struct{})
	for _, att := range c.Attestations {
		for _, spelling := range attestation.EquivalentTypes(att.Type) {
			have[spelling] = struct{}{}
		}
	}
	for _, t := range required {
		if _, ok := have[t]; !ok {
			return false
		}
	}
	return true
}

// closureIntersectOne returns one candidate's matchable subject digests that
// intersect the closure set — the shared extraction behind the batch guard's
// closureIntersections and the streamed pipeline's fanoutTracker, so the two
// paths can never disagree on what counts as a candidate's closure
// connection.
//
// TRUST BOUNDARY. This is a VERIFICATION verdict input, so the subjects and the
// git-attested scope MUST come from the SIGNATURE-VERIFIED payload — the same
// source of truth the artifact-substitution guard (payloadMatchesSubjects) uses
// — never from ce.Statement / ce.SubjectMatchScope(), which read the
// Statement/Collection struct fields the UNTRUSTED source populates. A malicious
// source can pass the substitution guard on real signed evidence and then
// project DIFFERENT subjects/types into the envelope to skew hub classification
// (inflate a victim digest's fan-out to demote genuine evidence, or shift which
// digests connect a candidate to the closure). Reading from the signed payload
// closes that.
//
// The envelope-projected fallback is reached ONLY when no signed payload is
// retained — a directly-constructed envelope with no untrusted source behind it
// (tests, legacy non-VerifiedSource paths). A candidate that passed signature
// verification always retains its payload, so the verified path never falls
// through to the projection (see VerifiedSubjectScope).
//
// Getting the scope/subject pairing wrong here is not a fail-open — this guard
// only ever REMOVES candidates, so it costs at most a false reject of real
// evidence — but it must not disagree with the index and the substitution guard
// about which digests connect a candidate to the closure.
func closureIntersectOne(ce source.CollectionEnvelope, closureSet map[string]struct{}) map[string]struct{} {
	subjects, scope, verified := ce.VerifiedSubjectScope()
	if !verified {
		// No signed payload retained: no untrusted source projected these, so the
		// envelope-decoded fields are the only — and safe — source. Never reached
		// for a production candidate that passed signature verification.
		subjects = ce.Statement.Subject
		scope = ce.SubjectMatchScope()
	}
	ds := make(map[string]struct{})
	for _, sub := range subjects {
		for algorithm, digest := range sub.Digest {
			if !scope.IsMatchableSubjectDigest(sub.Name, algorithm, digest) {
				continue
			}
			// Keyed algorithm:value (#9816): a value under one algorithm never
			// intersects a seed of another.
			key := cryptoutil.SubjectDigestKey(algorithm, digest)
			if _, ok := closureSet[key]; ok {
				ds[key] = struct{}{}
			}
		}
	}
	return ds
}

// fanoutTracker is the streaming counterpart of the guard's counting pass
// (closureIntersections): it accumulates per-digest fan-out counts as
// functionary-AUTHORIZED candidates arrive, so the interleaved step pipeline
// can (a) skip gate evaluation for candidates that are ALREADY provably
// hub-only — counts only grow, so a candidate whose every closure digest has
// exceeded maxFanout can never be admitted by the final classification — and
// (b) reproduce the batch guard's end-of-set hub classification exactly
// (classifyAdmission over the final counts). The authorization precondition
// documented on filterHubOnlyPassed applies unchanged: only candidates that
// passed this step's functionary triage may be added.
type fanoutTracker struct {
	maxFanout   int
	boundCommit string
	required    []string
	closureSet  map[string]struct{}
	fanout      map[string]int
}

// isBoundCommitDigest reports whether a closure digest is the verify's commit
// binding, which is never classified as a hub (see filterHubOnlyPassed). The
// binding is normalized lower-case hex; the comparison folds case the way the
// binding check itself does.
//
// digest is a closure KEY (algorithm:value); only its value half is compared,
// exactly as before keys existed. The exemption can only keep a candidate that
// still has to pass the step gate and the commit-binding check itself.
func isBoundCommitDigest(digest, boundCommit string) bool {
	if boundCommit == "" {
		return false
	}
	if _, value, ok := cryptoutil.ParseSubjectDigestKey(digest); ok {
		digest = value
	}
	return strings.EqualFold(digest, boundCommit)
}

// newFanoutTracker returns nil when the guard is disabled (non-positive
// limit or empty closure), mirroring filterHubOnlyPassed's no-op condition.
func newFanoutTracker(closure []string, maxFanout int, boundCommit string, required []string) *fanoutTracker {
	if maxFanout <= 0 || len(closure) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(closure))
	for _, d := range closure {
		set[cryptoutil.NormalizeSubjectSeed(d)] = struct{}{}
	}
	return &fanoutTracker{maxFanout: maxFanout, boundCommit: boundCommit, required: required, closureSet: set, fanout: map[string]int{}}
}

// add records one authorized candidate's subjects, returning its
// closure-intersection set and whether the candidate is already PROVABLY
// hub-only or closure-disjoint — a verdict later candidates can only confirm
// (fan-out counts are monotone), never reverse. Provably-rejected candidates
// need no gate evaluation: their gate verdict would be discarded by the
// final classification anyway, and skipping it bounds the guard-active
// pipeline's extra gate work at ~maxFanout evaluations per hub digest.
func (ft *fanoutTracker) add(ce source.CollectionEnvelope) (map[string]struct{}, bool) {
	ds := closureIntersectOne(ce, ft.closureSet)
	counted := carriesRequiredTypes(ce.Collection, ft.required)
	provablyRejected := true
	for d := range ds {
		if counted {
			ft.fanout[d]++
		}
		if ft.fanout[d] <= ft.maxFanout || isBoundCommitDigest(d, ft.boundCommit) {
			provablyRejected = false
		}
	}
	return ds, provablyRejected
}

// clone is a tracker holding ft's counts, to count more candidates without
// changing ft.
func (ft *fanoutTracker) clone() *fanoutTracker {
	cp := *ft
	cp.fanout = make(map[string]int, len(ft.fanout))
	for d, n := range ft.fanout {
		cp.fanout[d] = n
	}
	return &cp
}

// admitsBeside reports whether the guard admits ce once every candidate ft
// holds is counted, plus ce itself when extra (ce is not among them yet):
// classifyAdmission over the hubs of ft with ce added. Only ce's own closure
// digests decide that, so ft's counts are read, never copied (#25898).
func (ft *fanoutTracker) admitsBeside(ce source.CollectionEnvelope, extra bool) bool {
	counted := extra && carriesRequiredTypes(ce.Collection, ft.required)
	for d := range closureIntersectOne(ce, ft.closureSet) {
		n := ft.fanout[d]
		if counted {
			n++
		}
		if n <= ft.maxFanout || isBoundCommitDigest(d, ft.boundCommit) {
			return true
		}
	}
	return false
}

// guardOver is the fan-out guard's tracker over the authorized candidates,
// even none, with each one's closure digests in order; a nil tracker when the
// guard is off (newFanoutTracker).
func guardOver(passed []PassedCollection, closure []string, maxFanout int, boundCommit string, required []string) (*fanoutTracker, []map[string]struct{}) {
	ft := newFanoutTracker(closure, maxFanout, boundCommit, required)
	if ft == nil {
		return nil, nil
	}
	digests := make([]map[string]struct{}, len(passed))
	for i, pc := range passed {
		digests[i], _ = ft.add(pc.Collection.CollectionEnvelope)
	}
	return ft, digests
}

// hubs returns the final hub-digest set, valid once every authorized
// candidate has been added.
func (ft *fanoutTracker) hubs() map[string]struct{} {
	hubs := make(map[string]struct{})
	for d, n := range ft.fanout {
		if n > ft.maxFanout && !isBoundCommitDigest(d, ft.boundCommit) {
			hubs[d] = struct{}{}
		}
	}
	return hubs
}

// classifyAdmission reports whether any of the candidate's closure digests is
// a non-hub (admitting), and otherwise returns the sorted hub digests it
// connected through, for the rejection reason.
func classifyAdmission(digests map[string]struct{}, hubs map[string]struct{}) (nonHub bool, hubOnly []string) {
	hubOnly = make([]string, 0, len(digests))
	for d := range digests {
		if _, isHub := hubs[d]; !isHub {
			return true, nil
		}
		hubOnly = append(hubOnly, d)
	}
	sort.Strings(hubOnly)
	return false, hubOnly
}

func hubRejectReason(hubOnly []string, maxFanout int) error {
	if len(hubOnly) == 0 {
		return fmt.Errorf("subject fan-out guard: candidate attests none of the verification closure's subject digests")
	}
	return fmt.Errorf(
		"subject fan-out guard: candidate's only connection to the verification closure is hub digest(s) %s, each matched by more than %d authorized candidates — evidence from other builds sharing a hub subject is not admitted to this verify",
		strings.Join(hubOnly, ", "), maxFanout)
}

// compactHubReject strips the retained bodies from a hub-rejected result.
// Delegates to compactRejected (policy.go), the shared write-only-downstream
// compaction now applied to EVERY rejection path; relative to the original
// hub-only compaction it additionally preserves Collection.Name and Warnings,
// which judge's deny-reason extraction reads.
func compactHubReject(c source.CollectionVerificationResult) source.CollectionVerificationResult {
	return compactRejected(c)
}
