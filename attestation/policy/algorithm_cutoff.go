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
}

// WithAlgorithmCutoff decides every step's functionary-matched signers under
// c when the step triages its collections, before the threshold, the step's
// gate and any cross-step read: a refused signer counts nowhere.
func WithAlgorithmCutoff(c AlgorithmCutoff) VerifyOption {
	return func(vo *verifyOptions) {
		vo.cutoff = &algorithmCutoff{AlgorithmCutoff: c, reads: map[evidenceseal.Gitoid]*recordRead{}}
	}
}

// algorithmCutoff is one verify's cutoff with its record reads, made once
// per gitoid, and the first refusal that rested on a read that failed.
type algorithmCutoff struct {
	AlgorithmCutoff
	mu     sync.Mutex
	reads  map[evidenceseal.Gitoid]*recordRead
	unread error
	now    time.Time // the decision time, set at the first decision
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
// ErrAlgorithmRefused with each reason.
func (c *algorithmCutoff) admit(ctx context.Context, statement source.CollectionVerificationResult) (admitted source.CollectionVerificationResult, refused error) {
	if c == nil {
		return statement, nil
	}
	refusedKeys, reasons := c.decideAll(ctx, statement.ValidFunctionaries, statement.Stored)
	if len(reasons) == 0 {
		return statement, nil
	}
	refused = fmt.Errorf("%w: %s", ErrAlgorithmRefused, strings.Join(reasons, "; "))
	admitted = withoutSignatures(statement, refusedKeys)
	for _, r := range reasons {
		admitted.Warnings = append(admitted.Warnings, "algorithm cutoff: "+r)
	}
	return admitted, refused
}

// decideAll decides each signer once and returns the refused ones
// (signatureKey) with each reason. A signature is named by its key id and the
// scheme it verified under: retirement is per algorithm, so one key verified
// under two schemes is decided twice. A verifier whose key id cannot be read
// is refused (fail closed). A refusal that rests on a read that failed is
// kept (noteUnread), so the verify ends with no verdict.
func (c *algorithmCutoff) decideAll(ctx context.Context, signers []cryptoutil.Verifier, stored *evidenceseal.Stored) (map[string]bool, []string) {
	refusedKeys, decided := map[string]bool{}, map[string]bool{}
	var reasons []string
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
			c.noteUnread(fmt.Errorf("%w: %w: %s", ErrCountersignUnread, ErrAlgorithmRefused, reason))
		}
		refusedKeys[key] = true
		reasons = append(reasons, reason)
	}
	return refusedKeys, reasons
}

// admitSigners is admit for signers decided outside a step's triage: the
// functionary-matched signers of an external attestation candidate and of a
// statement an external reads (related, subjectFrom)
// (#25825). kept is signers less every one refused; keptStamps is stamps less
// every key id a refused signature carries, as withoutSignatures keeps them.
// refused is nil when none was refused, else ErrAlgorithmRefused with each
// reason. A nil cutoff admits every signer.
func (c *algorithmCutoff) admitSigners(ctx context.Context, signers []cryptoutil.Verifier, stamps map[string][]time.Time, stored *evidenceseal.Stored) (kept []cryptoutil.Verifier, keptStamps map[string][]time.Time, refused error) {
	if c == nil {
		return signers, stamps, nil
	}
	refusedKeys, reasons := c.decideAll(ctx, signers, stored)
	if len(reasons) == 0 {
		return signers, stamps, nil
	}
	admitted := withoutSignatures(source.CollectionVerificationResult{Verifiers: signers, VerifiedTimestampsByKeyID: stamps}, refusedKeys)
	return admitted.Verifiers, admitted.VerifiedTimestampsByKeyID, fmt.Errorf("%w: %s", ErrAlgorithmRefused, strings.Join(reasons, "; "))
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
// countersign records that could not be read, wherever it fell: a rejected
// collection, a signer dropped from a collection that still passed, a
// tentative consumer, or a collection a later filter would have excluded.
// Any one ends the verify with no verdict: a record that could not be read is
// never a permissive answer (CLAUDE.md, "Design rules"), and the engine does
// not decide whether the read could have mattered. Precedent: a search that
// fails ends the verify the same way (ErrEvidenceUnavailable,
// verifyStepsRound). Nil without a cutoff.
func (c *algorithmCutoff) unreadRefusal() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unread
}
