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
	"slices"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
)

// inputSignature is where Verify read a policy input's signer: the stored
// bytes of its envelope, which a countersign record must cover, and every
// verifier of the envelope that carries the signer's key id, the signer
// included. Timestamps are kept by key id alone, so the times of those
// signatures cannot be told apart.
type inputSignature struct {
	stored  *evidenceseal.Stored
	sameKey []cryptoutil.Verifier
}

// verifiersByKeyID groups vs by key id, once per envelope; a verifier whose
// key id cannot be read is in no group.
func verifiersByKeyID(vs []cryptoutil.Verifier) map[string][]cryptoutil.Verifier {
	out := map[string][]cryptoutil.Verifier{}
	for _, v := range vs {
		if v == nil {
			continue
		}
		if kid, err := v.KeyID(); err == nil {
			out[kid] = append(out[kid], v)
		}
	}
	return out
}

// classesThatTurnOnSteps is every class that, added to the caller's scope,
// would turn on a step: a class some step the pusher takes applies to
// (pusherScoped, the steps the verify keeps next) and the scope does not
// already hold. An addition of any other class changes nothing the verify
// reads. The error is pusherScoped's, the refusal the verify returns next.
func (p Policy) classesThatTurnOnSteps(vo *verifyOptions) (map[string]bool, error) {
	taken, err := p.pusherScoped(vo)
	if err != nil {
		return nil, err
	}
	needed := map[string]bool{}
	for _, st := range taken.Steps {
		if class := stepClass(st); class != "" && !slices.Contains(vo.classScope.Classes, class) {
			needed[class] = true
		}
	}
	return needed, nil
}

// admitAdditions is the policy-additions whose signers the algorithm cutoff
// lets count (#25877). Only an addition that would turn on a step is decided
// (additionValid: its commit is in the change, and its signer is the pusher
// for "self" or a functionary the class names; and needed names its class),
// and every such one is, before any class is requested. An addition whose
// signer has no such authority reads no record and adds nothing, as before;
// one whose class turns on no step is kept undecided, since it changes
// nothing. A nil cutoff admits every addition.
func (c *algorithmCutoff) admitAdditions(ctx context.Context, p Policy, cc ChangeContext, adds []VerifiedAddition, match signerMatcher, needed map[string]bool) []VerifiedAddition {
	if c == nil {
		return adds
	}
	var out []VerifiedAddition
	for _, r := range adds {
		if !additionValid(p, cc, r, match) {
			continue
		}
		if !needed[r.Class] || c.admitsInput(ctx, r.signed, r.Signer.verifier) {
			out = append(out, r)
		}
	}
	return out
}

// admitExceptions is the policy-exceptions for step that would waive it and
// whose signers the algorithm cutoff lets count (#25877). Only an exception
// that would waive the step is decided (exceptionValid: bound to this exact
// change, signed by a waiver functionary, within its expiry and maxTtl, not
// by the pusher's owner under separate), and every such one is, before
// waivingException picks one: the order a source lists exceptions in never
// decides whether a record that could not be read ends the verify.
//
// An exception's time is its key id's (exceptionsOf). It counts only when
// the cutoff admits every signature of the envelope under that key id, so a
// time a retired signature carries never dates a live one of the same key.
// A nil cutoff admits every exception.
func (c *algorithmCutoff) admitExceptions(ctx context.Context, p Policy, step string, cc ChangeContext, excs []VerifiedException, match signerMatcher) []VerifiedException {
	if c == nil {
		return excs
	}
	st, ok := p.Steps[step]
	if !ok || st.Waiver == nil {
		return nil
	}
	var out []VerifiedException
	// Exceptions read under one key id of one envelope share a signature
	// (exceptionsOf), decided once.
	admitted := map[*inputSignature]bool{}
	for _, e := range excs {
		if e.Step != step || e.signed == nil || !exceptionValid(cc, *st.Waiver, e, match) {
			continue
		}
		ok, decided := admitted[e.signed]
		if !decided {
			ok = c.admitsInput(ctx, e.signed, e.signed.sameKey...)
			admitted[e.signed] = ok
		}
		if ok {
			out = append(out, e)
		}
	}
	return out
}

// admitsInput reports whether the cutoff admits every one of signers, read
// from sig. A missing sig, no signer, or a nil one admits nothing (fail
// closed). A refusal that rests on a read that failed is kept, so the verify
// ends with no verdict (decideAll).
func (c *algorithmCutoff) admitsInput(ctx context.Context, sig *inputSignature, signers ...cryptoutil.Verifier) bool {
	if sig == nil || len(signers) == 0 || slices.Contains(signers, nil) {
		return false
	}
	_, _, refused := c.admitSigners(ctx, signers, nil, sig.stored)
	return refused == nil
}
