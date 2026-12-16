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
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/policyinput"
	"github.com/aflock-ai/rookery/attestation/source"
)

// ReasonAdditionsNeedChange: the policy declares an additions menu and the
// caller supplied no change (WithChange), so the engine cannot tell which
// policy-addition attestations belong to it. Skipping them would skip the
// steps they turn on.
const ReasonAdditionsNeedChange = "additions-need-change"

// ReasonChangeNotSubject: the change's head is not among the subjects
// Verify was asked about (WithSubjectDigests), so an exception or addition
// for that change says nothing about the evidence verified.
const ReasonChangeNotSubject = "change-not-subject"

// ReasonLineageIncomplete: a lineage commit has no gitoid in the change, so
// its policy-addition attestations cannot be searched; reading the rest
// would skip a step one of them turns on.
const ReasonLineageIncomplete = "lineage-incomplete"

// WithChange supplies the change a policy's additions and waivers are judged
// against. Its head must be one of the subject digests. Verify then reads
// verified policy-addition statements on the change's commits into the
// class scope, and counts a failing step with a waiver as waived by a
// verified policy-exception for this exact change. Verify judges an
// exception's times at its own clock; cc.Now is ignored.
func WithChange(cc ChangeContext) VerifyOption {
	return func(vo *verifyOptions) { c := cc; vo.change = &c }
}

// changeIsSubject reports whether head is one of the subject digests, given
// bare or as a commit id's match key (sha1:<id>, sha256:<id>), the form
// cilock and the platform seed a commit with (cryptoutil.SubjectDigestKey).
func changeIsSubject(subjectDigests []string, head string) bool {
	if head == "" {
		return false
	}
	for _, d := range subjectDigests {
		if d == head {
			return true
		}
		if alg, v, ok := cryptoutil.ParseSubjectDigestKey(d); ok && v == head && (alg == "sha1" || alg == "sha256") {
			return true
		}
	}
	return false
}

// changeNow is the caller's change judged at this verification's clock.
func changeNow(vo *verifyOptions) ChangeContext {
	cc := *vo.change
	cc.Now = time.Now()
	return cc
}

// StepWaived records the policy-exception that waived a failing step.
type StepWaived struct {
	Signer   string
	SignedAt time.Time
	Expires  time.Time
}

func (p Policy) declaresWaiver() bool {
	for _, st := range p.Steps {
		if st.Waiver != nil {
			return true
		}
	}
	return false
}

// readExceptionsFor searches the verified source for the change's
// policy-exception statements, when a step of the (scoped) policy declares a
// waiver. A search error is returned, never read as "none".
func (p Policy) readExceptionsFor(ctx context.Context, vo *verifyOptions) ([]VerifiedException, error) {
	if vo.change == nil || !p.declaresWaiver() {
		return nil, nil
	}
	return readExceptions(ctx, vo.verifiedSource, *vo.change)
}

func readAdditions(ctx context.Context, src source.VerifiedSourcer, cc ChangeContext) ([]VerifiedAddition, error) {
	if !slices.Contains(cc.Lineage, cc.Head) {
		return nil, ErrPolicyRefused{Reason: ReasonLineageIncomplete,
			Detail: fmt.Sprintf("the lineage does not name the head %s", cc.Head)}
	}
	for _, c := range cc.Lineage {
		if cc.LineageGitoids[c] == "" {
			return nil, ErrPolicyRefused{Reason: ReasonLineageIncomplete,
				Detail: fmt.Sprintf("lineage commit %s has no gitoid in the change", c)}
		}
	}
	digests := make([]string, 0, len(cc.LineageGitoids))
	for _, d := range cc.LineageGitoids {
		digests = append(digests, d)
	}
	sort.Strings(digests)
	envs, err := src.SearchByPredicateType(ctx, []string{policyinput.PolicyAdditionType}, digests)
	if err != nil {
		return nil, fmt.Errorf("read policy-addition attestations: %w", err)
	}
	var out []VerifiedAddition
	for _, env := range envs {
		st, ok := parseInput(env)
		if !ok || st.PolicyAddition == nil || cc.LineageGitoids[st.Commit] != st.CommitDigest {
			continue
		}
		for _, v := range env.Verifiers {
			out = append(out, VerifiedAddition{Class: st.PolicyAddition.Class, Commit: st.Commit, Signer: inputSignerOf(v),
				signed: &inputSignature{stored: env.Stored}})
		}
	}
	return out, nil
}

func readExceptions(ctx context.Context, src source.VerifiedSourcer, cc ChangeContext) ([]VerifiedException, error) {
	digest, err := policyinput.ChangeDigest(cc.Repo, cc.Head, cc.Tree, cc.Base)
	if err != nil {
		return nil, fmt.Errorf("change: %w", err)
	}
	envs, err := src.SearchByPredicateType(ctx, []string{policyinput.PolicyExceptionType}, []string{digest})
	if err != nil {
		return nil, fmt.Errorf("read policy-exception attestations: %w", err)
	}
	var out []VerifiedException
	for _, env := range envs {
		st, ok := parseInput(env)
		if !ok || st.PolicyException == nil || st.ChangeDigestHex != digest || st.PolicyException.Repo != cc.Repo {
			continue
		}
		out = append(out, exceptionsOf(env, *st.PolicyException)...)
	}
	return out, nil
}

func parseInput(env source.StatementEnvelope) (policyinput.Statement, bool) {
	if len(env.Errors) > 0 || len(env.Verifiers) == 0 {
		return policyinput.Statement{}, false
	}
	st, err := policyinput.ParseStatement(env.Envelope.Payload)
	return st, err == nil
}

// exceptionsOf yields one exception per verifier whose signature carries
// exactly one timestamp-authority time; a signature with none, or with
// several that disagree, waives nothing. Each keeps every verifier of the
// envelope under its key id, so the algorithm cutoff can refuse a time a
// retired signature of that key carries (admitExceptions).
func exceptionsOf(env source.StatementEnvelope, pe policyinput.PolicyException) []VerifiedException {
	var out []VerifiedException
	sigs := map[string]*inputSignature{}
	for kid, same := range verifiersByKeyID(env.Verifiers) {
		sigs[kid] = &inputSignature{stored: env.Stored, sameKey: same}
	}
	for _, v := range env.Verifiers {
		kid, err := v.KeyID()
		if err != nil {
			continue
		}
		times := env.VerifiedTimestampsByKeyID[kid]
		if len(times) == 0 {
			continue
		}
		at := times[0]
		agree := true
		for _, t := range times[1:] {
			agree = agree && t.Equal(at)
		}
		if !agree {
			continue
		}
		out = append(out, VerifiedException{Step: pe.Step, Head: pe.Head, Tree: pe.Tree, Base: pe.Base,
			Signer: inputSignerOf(v), SignedAt: at, Expires: pe.Expires,
			signed: sigs[kid]})
	}
	return out
}

// inputSignerOf reads a signer from its verified certificate: a person when
// the leaf states aal2 or above and names one email, otherwise a machine
// named by its one URI SAN (or key id).
func inputSignerOf(v cryptoutil.Verifier) InputSigner {
	s := InputSigner{verifier: v}
	if xv, ok := v.(*cryptoutil.X509Verifier); ok {
		cert := xv.Certificate()
		if leafAssuranceRank(cert) >= minAssuranceRanks["aal2"] && len(cert.EmailAddresses) == 1 {
			s.ID, s.Person = cert.EmailAddresses[0], true
			return s
		}
		if len(cert.URIs) == 1 {
			s.ID = cert.URIs[0].String()
		}
		return s
	}
	s.ID, _ = v.KeyID()
	return s
}

func verifierMatcher(trustBundles map[string]TrustBundle) signerMatcher {
	return func(f Functionary, s InputSigner) bool {
		return s.verifier != nil && f.Validate(s.verifier, trustBundles) == nil
	}
}

// scopeWithAdditions refuses a change that is not the verified subject and
// a policy whose additions cannot be read, then reads the change's
// policy-addition statements and adds the classes valid ones request to the
// caller's class scope. A search error is returned, never read as "none": an
// absent addition would skip a step.
func (p Policy) scopeWithAdditions(ctx context.Context, vo *verifyOptions, match signerMatcher) error {
	if vo.change != nil && !changeIsSubject(vo.subjectDigests, vo.change.Head) {
		return ErrPolicyRefused{Reason: ReasonChangeNotSubject,
			Detail: fmt.Sprintf("the change head %q is not one of the subject digests", vo.change.Head)}
	}
	if len(p.Additions) == 0 {
		return nil
	}
	if vo.change == nil {
		return ErrPolicyRefused{Reason: ReasonAdditionsNeedChange,
			Detail: "the policy declares additions; supply the change (policy.WithChange) so its policy-addition attestations are read"}
	}
	additions, err := readAdditions(ctx, vo.verifiedSource, *vo.change)
	if err != nil {
		return err
	}
	// Without a class scope every step already runs: no addition changes
	// what is verified, so none is decided and no record is read.
	if vo.classScope == nil {
		return nil
	}
	// The algorithm cutoff decides the signer of every addition that would
	// turn on a step (#25877): a refused one adds no class.
	needed, err := p.classesThatTurnOnSteps(vo)
	if err != nil {
		return err
	}
	additions = vo.cutoff.admitAdditions(ctx, p, *vo.change, additions, match, needed)
	requested := requestedClasses(p, *vo.change, additions, match)
	if len(requested) == 0 {
		return nil
	}
	scope := *vo.classScope
	scope.Classes = append(append([]string{}, scope.Classes...), requested...)
	vo.classScope = &scope
	return nil
}

// applyWaivers marks each failing step a valid exception waives, and records
// on every step whether only a person can satisfy it. The algorithm cutoff
// decides the signer of every exception that would waive a failing step
// before one is chosen (admitExceptions, #25877).
func (p Policy) applyWaivers(ctx context.Context, vo *verifyOptions, results map[string]StepResult, exceptions []VerifiedException, match signerMatcher) {
	if vo.change == nil {
		for name, result := range results {
			result.NeedsPerson = stepNeedsPerson(p.Steps[name])
			results[name] = result
		}
		return
	}
	// One clock reading for every step: each is judged at the same instant.
	cc := changeNow(vo)
	for name, result := range results {
		result.NeedsPerson = stepNeedsPerson(p.Steps[name])
		if !result.HasPassed() {
			eligible := vo.cutoff.admitExceptions(ctx, p, name, cc, exceptions, match)
			if e, ok := waivingException(p, name, cc, eligible, match); ok {
				result.Waived = &StepWaived{Signer: e.Signer.ID, SignedAt: e.SignedAt, Expires: e.Expires}
			}
		}
		results[name] = result
	}
}
