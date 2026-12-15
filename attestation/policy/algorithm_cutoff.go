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
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/algpolicy"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
	"github.com/aflock-ai/rookery/attestation/source"
)

// ErrAlgorithmRefused marks a collection whose functionary-matched signers the
// algorithm cutoff refused (WithAlgorithmCutoff).
var ErrAlgorithmRefused = errors.New("the algorithm cutoff refuses the collection's signers")

// ErrCountersignUnread marks a verify that met a signer past its cutoff
// whose countersign records could not be read (no store, a 403 or 503, an
// unparseable delivery, a source that kept no digest of the stored bytes).
// It wraps ErrEvidenceUnavailable: a record might have carried the signer,
// so the verify reaches no verdict (NoVerdict), never a denial and never a
// pass, wherever the collection would have gone.
var ErrCountersignUnread = fmt.Errorf("%w: countersign records could not be read", ErrEvidenceUnavailable)

// CountersignRecords returns every countersign record stored for an envelope
// gitoid. An error means the records could not be learned, never that there
// are none; only a nil error with an empty list is "no record".
type CountersignRecords func(ctx context.Context, gitoid string) ([]evidenceseal.Countersignature, error)

// AlgorithmCutoff decides each functionary-matched signer under an algorithm
// policy (docs/design/planned/evidence-countersignature.md, slice 3b). Past
// a signer's cutoff it counts only when a record by a pinned key, made before
// the cutoff, covers the exact stored bytes of its envelope.
type AlgorithmCutoff struct {
	Policy algpolicy.Policy
	// Pins are the SHA-256 of each trusted countersign key's DER SPKI.
	Pins []string
	// Records reads the records; nil means there is no store to read them from.
	Records CountersignRecords
	// Now is the decision time, read once per verify; nil is time.Now.
	Now func() time.Time
	// PolicyStored names the exact bytes the policy envelope was read from,
	// which a record must bind for the policy's own signer to count past its
	// cutoff (PolicySignerDecision, #25825). Nil when the caller kept none:
	// a retired policy signer is then no verdict.
	PolicyStored *evidenceseal.Stored
}

// WithAlgorithmCutoff decides every step's functionary-matched signers under
// c when the step triages its collections, before the threshold, the step's
// gate and any cross-step read: a refused signer counts nowhere.
func WithAlgorithmCutoff(c AlgorithmCutoff) VerifyOption {
	return func(vo *verifyOptions) {
		vo.cutoff = &algorithmCutoff{cutoffState: &cutoffState{AlgorithmCutoff: c, reads: map[evidenceseal.Gitoid]*recordRead{}}}
	}
}

// algorithmCutoff is one verify's cutoff. A scoped view (scoped) shares the
// verify's state and holds back each unread refusal it meets until the search
// that met it has run its out-of-scope filters (settle).
type algorithmCutoff struct {
	*cutoffState
	scope *unreadScope
}

// cutoffState is one verify's record reads, made once per gitoid, and the
// first refusal that rested on a read that failed.
type cutoffState struct {
	AlgorithmCutoff
	mu     sync.Mutex
	reads  map[evidenceseal.Gitoid]*recordRead
	unread error
	now    time.Time // the decision time, set at the first decision
}

// unreadScope collects one search's unread refusals.
type unreadScope struct {
	mu    sync.Mutex
	found []unreadCandidate
}

// unreadCandidate is a collection a signer was refused from on a read that
// failed. shadow is the collection as it would be had every such record
// carried its signer: only the signers refused on records that were read are
// taken out. passed is whether the collection passed triage without them.
type unreadCandidate struct {
	shadow source.CollectionVerificationResult
	passed bool
	err    error
}

// recordRead is one gitoid's read; done closes when recs and err are set.
type recordRead struct {
	done chan struct{}
	recs []evidenceseal.Countersignature
	err  error
}

// admit removes every functionary-matched signature the cutoff refuses from
// every per-signer field of the collection (withoutSignatures), so the
// functionary match, the timestamp constraint and the threshold read only
// admitted signatures. refused is nil when no signer was refused, else
// ErrAlgorithmRefused with each reason. unread is non-nil when a refusal
// rested on a read that failed: it carries that refusal and the collection
// with only the signers refused on records that were read taken out.
func (c *algorithmCutoff) admit(ctx context.Context, statement source.CollectionVerificationResult) (admitted source.CollectionVerificationResult, unread *unreadCandidate, refused error) {
	if c == nil {
		return statement, nil, nil
	}
	d := c.decideAll(ctx, statement.ValidFunctionaries, statement.Stored)
	if len(d.reasons) == 0 {
		return statement, nil, nil
	}
	if d.unread != nil {
		unread = &unreadCandidate{shadow: withoutSignatures(statement, d.denied), err: d.unread}
	}
	refused = fmt.Errorf("%w: %s", ErrAlgorithmRefused, strings.Join(d.reasons, "; "))
	admitted = withoutSignatures(statement, d.refused)
	for _, r := range d.reasons {
		admitted.Warnings = append(admitted.Warnings, "algorithm cutoff: "+r)
	}
	return admitted, unread, refused
}

// signerDecisions is decideAll's answer: the refused signers (signatureKey)
// with each reason, those of them refused on records that were read (denied),
// and the first refusal that rested on a read that failed (unread).
type signerDecisions struct {
	refused, denied map[string]bool
	reasons         []string
	unread          error
}

// decideAll decides each signer once. A signature is named by its key id and
// the scheme it verified under: retirement is per algorithm, so one key
// verified under two schemes is decided twice. A verifier whose key id cannot
// be read is refused (fail closed). The caller decides what an unread refusal
// does: a step's triage holds it for the search (hold), anything else notes it
// for the verify.
func (c *algorithmCutoff) decideAll(ctx context.Context, signers []cryptoutil.Verifier, stored *evidenceseal.Stored) signerDecisions {
	d := signerDecisions{refused: map[string]bool{}, denied: map[string]bool{}}
	decided := map[string]bool{}
	for _, v := range signers {
		if v == nil {
			continue
		}
		key := signatureKey(v)
		if decided[key] {
			continue
		}
		decided[key] = true
		reason, readErr := c.decide(ctx, v, stored)
		if reason == "" {
			continue
		}
		if readErr != nil {
			reason += fmt.Sprintf(" (countersign records could not be read: %v)", readErr)
			if d.unread == nil {
				d.unread = fmt.Errorf("%w: %w: %s", ErrCountersignUnread, ErrAlgorithmRefused, reason)
			}
		} else {
			d.denied[key] = true
		}
		d.refused[key] = true
		d.reasons = append(d.reasons, reason)
	}
	return d
}

// admitSigners is admit for signers decided outside a step's triage: the
// functionary-matched signers of an external attestation candidate and of a
// statement an external reads (related, subjectFrom)
// (#25825). kept is signers less every one refused; keptStamps is stamps less
// every key id a refused signature carries, as withoutSignatures keeps them.
// refused is nil when none was refused, else ErrAlgorithmRefused with each
// reason. A nil cutoff admits every signer. An unread refusal here is noted
// for the verify, so it ends with no verdict.
func (c *algorithmCutoff) admitSigners(ctx context.Context, signers []cryptoutil.Verifier, stamps map[string][]time.Time, stored *evidenceseal.Stored) (kept []cryptoutil.Verifier, keptStamps map[string][]time.Time, refused error) {
	if c == nil {
		return signers, stamps, nil
	}
	d := c.decideAll(ctx, signers, stored)
	if d.unread != nil {
		c.noteUnread(d.unread)
	}
	if len(d.reasons) == 0 {
		return signers, stamps, nil
	}
	admitted := withoutSignatures(source.CollectionVerificationResult{Verifiers: signers, VerifiedTimestampsByKeyID: stamps}, d.refused)
	return admitted.Verifiers, admitted.VerifiedTimestampsByKeyID, fmt.Errorf("%w: %s", ErrAlgorithmRefused, strings.Join(d.reasons, "; "))
}

// withoutSignatures is the collection with the signatures named in refused
// (signatureKey) taken out of every field that carries a signer: Verifiers,
// ValidFunctionaries, VerifiedTimestampsByKeyID and the envelope's
// signatures. Timestamps are kept by key id alone, so a key id any refused
// signature carries loses its timestamps even when another of its signatures
// was admitted: they cannot be told apart, and a retired signature's time
// must not vouch for a live one. Every field is copied, never edited in place:
// the source may share them.
func withoutSignatures(statement source.CollectionVerificationResult, refused map[string]bool) source.CollectionVerificationResult {
	kids := map[string]bool{}
	for key := range refused {
		kid, _, _ := strings.Cut(key, "\x00")
		kids[kid] = true
	}
	keep := func(v cryptoutil.Verifier) bool { return v != nil && !refused[signatureKey(v)] }
	statement.ValidFunctionaries = filterVerifiers(statement.ValidFunctionaries, keep)
	statement.Verifiers = filterVerifiers(statement.Verifiers, keep)
	if statement.VerifiedTimestampsByKeyID != nil {
		stamps := make(map[string][]time.Time, len(statement.VerifiedTimestampsByKeyID))
		for kid, ts := range statement.VerifiedTimestampsByKeyID {
			if !kids[kid] {
				stamps[kid] = append([]time.Time(nil), ts...)
			}
		}
		statement.VerifiedTimestampsByKeyID = stamps
	}
	if statement.Envelope.Signatures != nil {
		sigs := make([]dsse.Signature, 0, len(statement.Envelope.Signatures))
		for _, sig := range statement.Envelope.Signatures {
			if !kids[sig.KeyID] {
				sigs = append(sigs, sig)
			}
		}
		statement.Envelope.Signatures = sigs
	}
	statement.Warnings = append([]string(nil), statement.Warnings...)
	return statement
}

// signatureKey names a verifier by its key id and the scheme it verified
// under; "" when the key id cannot be read.
func signatureKey(v cryptoutil.Verifier) string {
	kid, err := v.KeyID()
	if err != nil || kid == "" {
		return ""
	}
	id, _ := cryptoutil.VerifiedAlgorithm(v)
	return kid + "\x00" + id
}

func filterVerifiers(vs []cryptoutil.Verifier, keep func(cryptoutil.Verifier) bool) []cryptoutil.Verifier {
	out := make([]cryptoutil.Verifier, 0, len(vs))
	for _, v := range vs {
		if keep(v) {
			out = append(out, v)
		}
	}
	return out
}

// decide is "" when v is admitted, else why not, with the read error the
// refusal rests on. The id is the one v verified under: for an X.509 signer,
// the one its roots' leafAlgorithms chose (cryptoutil.VerifiedAlgorithm).
func (c *algorithmCutoff) decide(ctx context.Context, v cryptoutil.Verifier, stored *evidenceseal.Stored) (string, error) {
	kid, kidErr := v.KeyID()
	if kid == "" {
		// A refusal on the signer itself, not on a read: a denial.
		return fmt.Sprintf("a signer whose key id cannot be read (%v)", kidErr), nil
	}
	now := c.decisionTime()
	id, bits := cryptoutil.VerifiedAlgorithm(v)
	k := algpolicy.Key{Algorithm: id, RSABits: bits}
	var d algpolicy.Decision
	var readErr error
	// Records matter only past a registered id's cutoff; an unregistered id
	// is refused whatever they say. With no pin no record can carry it, so
	// none is read.
	if _, registered := cryptoutil.LookupAlgorithm(id); !registered || c.Policy.Live(algpolicy.Algorithms, id, now) || len(c.Pins) == 0 {
		d = c.Policy.Decide(algpolicy.Algorithms, k, now, nil)
	} else {
		var recs []evidenceseal.Countersignature
		recs, readErr = c.read(ctx, stored)
		var s evidenceseal.Stored // the zero Stored, which no record names
		if stored != nil {
			s = *stored
		}
		d = evidenceseal.DecideStored(c.Policy, k, now, s, recs, c.Pins)
	}
	if d.Accept {
		return "", nil
	}
	return fmt.Sprintf("signer %s (%s): %s", shortKey(kid), id, d.Reason), readErr
}

// decisionTime is the time every decision of this verify is made at, read
// once at the first decision: the fixed-point rounds and chained hops
// re-triage the same collections, and a cutoff passing between two of them
// must not decide one signer two ways.
func (c *algorithmCutoff) decisionTime() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.now.IsZero() {
		c.now = time.Now()
		if c.Now != nil {
			c.now = c.Now()
		}
	}
	return c.now
}

// read returns the records for the stored bytes, fetched once per gitoid.
// Reads of different gitoids run at once; a second read of one gitoid waits
// for the first.
func (c *algorithmCutoff) read(ctx context.Context, stored *evidenceseal.Stored) ([]evidenceseal.Countersignature, error) {
	if stored == nil {
		return nil, errors.New("the source kept no digest of this envelope's stored bytes")
	}
	if c.Records == nil {
		return nil, errors.New("no countersign store is configured")
	}
	c.mu.Lock()
	r, ok := c.reads[stored.Gitoid]
	if !ok {
		r = &recordRead{done: make(chan struct{})}
		c.reads[stored.Gitoid] = r
	}
	c.mu.Unlock()
	if ok {
		select {
		case <-r.done:
			return r.recs, r.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	r.recs, r.err = c.Records(ctx, stored.Gitoid.String())
	if r.err != nil {
		r.recs = nil
	}
	close(r.done)
	return r.recs, r.err
}

// scoped is a view of c for one search: it holds back each unread refusal
// triage meets (hold) until the search settles them once its out-of-scope
// filters are known (settle). Nil without a cutoff.
func (c *algorithmCutoff) scoped() *algorithmCutoff {
	if c == nil {
		return nil
	}
	return &algorithmCutoff{cutoffState: c.cutoffState, scope: &unreadScope{}}
}

// holding reports whether the scope holds an unread refusal to settle.
func (c *algorithmCutoff) holding() bool {
	if c == nil || c.scope == nil {
		return false
	}
	c.scope.mu.Lock()
	defer c.scope.mu.Unlock()
	return len(c.scope.found) > 0
}

// hold records the unread refusal triage met on one of step's collections;
// passed is whether the collection passed triage without the refused
// signers. A collection that fails the functionary match, its timestamp
// constraint or the threshold even with every unread signer admitted still
// ends the verify with no verdict: those are not out-of-scope filters, and
// the engine does not decide at triage whether the read could have mattered.
// Without a scope there is no search to settle it, so the refusal stands.
func (c *algorithmCutoff) hold(step Step, u *unreadCandidate, passed bool, trustBundles map[string]TrustBundle) {
	if c == nil || u == nil {
		return
	}
	if c.scope == nil || step.triageTrustedCollection(u.shadow) != nil || step.checkThreshold(u.shadow, trustBundles, time.Now()) != nil {
		c.noteUnread(u.err)
		return
	}
	u.passed = passed
	c.scope.mu.Lock()
	defer c.scope.mu.Unlock()
	c.scope.found = append(c.scope.found, *u)
}

// settle decides the unread refusals the scope held for one search of step
// (#25863). Each unread record may or may not carry its signer, so a held
// collection is out of the verify's scope only when it is out whatever the
// others say: the subject fan-out guard rejects it, or the gate would never
// evaluate it (named for another step, gated: a step gate follows this
// search; or not bound to the verify's commit). guard is the search's fan-out
// tracker over the collections it authorized, even none, and digests[i] the
// closure digests of the i-th of them; nil when the guard is off. Admitting
// the held signers must also leave every authorized collection's fan-out
// admission as it was, or a counted collection that turns a digest into a
// hub would have demoted evidence that passed. Anything else ends the verify with no verdict, including a
// collection only the step's attestation, rego or AI checks, the artifact
// chain or the orphan rule would have excluded: those are not decided here.
func (c *algorithmCutoff) settle(step Step, guard *fanoutTracker, digests []map[string]struct{}, boundCommit string, gated bool) {
	if c == nil || c.scope == nil {
		return
	}
	c.scope.mu.Lock()
	found := c.scope.found
	c.scope.found = nil
	c.scope.mu.Unlock()
	if len(found) == 0 {
		return
	}
	if demotesAuthorized(guard, digests, found) {
		c.noteUnread(found[0].err)
		return
	}
	for _, u := range found {
		if !outOfScope(step, u, guard, boundCommit, gated) {
			c.noteUnread(u.err)
			return
		}
	}
}

// demotesAuthorized reports whether counting every held collection into the
// search's fan-out guard, as if its unread signers were admitted, changes any
// authorized collection's admission (digests[i] is the i-th one's closure
// digests). Counts only grow, so the most hubs come with all of them
// counted: when that set demotes nothing, no subset of the records does.
func demotesAuthorized(guard *fanoutTracker, digests []map[string]struct{}, found []unreadCandidate) bool {
	if guard == nil {
		return false
	}
	all := guard.clone()
	for _, u := range found {
		if !u.passed { // a collection the search authorized is counted already
			all.add(u.shadow.CollectionEnvelope)
		}
	}
	was, now := guard.hubs(), all.hubs()
	for _, ds := range digests {
		before, _ := classifyAdmission(ds, was)
		after, _ := classifyAdmission(ds, now)
		if before != after {
			return true
		}
	}
	return false
}

// outOfScope reports whether a held collection never reaches step's verdict
// with its unread signers admitted, whatever the other held records say: the
// fan-out guard rejects it even counted beside the authorized collections
// alone (the fewest hubs it can meet, since counts only grow), or the gate
// would skip it for its name (gated) or refuse it for another commit before
// any other check. guard is nil when the guard is off.
func outOfScope(step Step, u unreadCandidate, guard *fanoutTracker, boundCommit string, gated bool) bool {
	if guard != nil {
		alone := guard
		if !u.passed { // a collection the search authorized is counted already
			alone = guard.clone()
			alone.add(u.shadow.CollectionEnvelope)
		}
		if admitted, _ := classifyAdmission(closureIntersectOne(u.shadow.CollectionEnvelope, alone.closureSet), alone.hubs()); !admitted {
			return true
		}
	}
	if gated && u.shadow.Collection.Name != step.Name {
		return true
	}
	return boundCommit != "" && checkCommitBinding(step.Name, u.shadow, boundCommit) != nil
}

// noteUnread keeps the first refusal that rested on a read that failed.
func (c *algorithmCutoff) noteUnread(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.unread == nil {
		c.unread = err
	}
}

// withCutoffRefusal adds the cutoff's refusal to a collection's rejection
// reason.
func withCutoffRefusal(reason, refused error) error {
	if refused == nil {
		return reason
	}
	return errors.Join(refused, reason)
}

// unreadRefusal is the first refusal of this verify that rested on
// countersign records that could not be read, on a collection the search's
// out-of-scope filters would keep (settle): a rejected collection, a signer
// dropped from a collection that still passed, or a tentative consumer. Any
// one ends the verify with no verdict: a record that could not be read is
// never a permissive answer (CLAUDE.md, "Design rules"). Precedent: a search
// that fails ends the verify the same way (ErrEvidenceUnavailable,
// verifyStepsRound). Nil without a cutoff.
func (c *algorithmCutoff) unreadRefusal() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unread
}
