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
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/policyinput"
	"github.com/aflock-ai/rookery/attestation/source"
)

// WithChange supplies the change a policy's waivers are judged against.
// Verify then counts a failing step with a waiver as waived by a verified
// policy-exception for this exact change.
func WithChange(cc ChangeContext) VerifyOption {
	return func(vo *verifyOptions) { c := cc; vo.change = &c }
}

// StepWaived records the policy-exception that waived a failing step.
type StepWaived struct {
	Signer   string
	SignedAt time.Time
	Expires  time.Time
}

// policyInputs are the verified policy inputs read for a change.
type policyInputs struct {
	exceptions []VerifiedException
}

func (p Policy) declaresWaiver() bool {
	for _, st := range p.Steps {
		if st.Waiver != nil {
			return true
		}
	}
	return false
}

// readPolicyInputs searches the verified source for the change's
// policy-exception statements. A search error is returned, never read as
// "none".
func (p Policy) readPolicyInputs(ctx context.Context, vo *verifyOptions) (policyInputs, error) {
	var in policyInputs
	if vo.change == nil {
		return in, nil
	}
	var err error
	if p.declaresWaiver() {
		if in.exceptions, err = readExceptions(ctx, vo.verifiedSource, *vo.change); err != nil {
			return in, err
		}
	}
	return in, nil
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
// several that disagree, waives nothing.
func exceptionsOf(env source.StatementEnvelope, pe policyinput.PolicyException) []VerifiedException {
	var out []VerifiedException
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
			Signer: inputSignerOf(v), SignedAt: at, Expires: pe.Expires})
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

// applyWaivers marks each failing step a valid exception waives, and records
// on every step whether only a person can satisfy it.
func (p Policy) applyWaivers(vo *verifyOptions, results map[string]StepResult, in policyInputs, match signerMatcher) {
	for name, result := range results {
		result.NeedsPerson = stepNeedsPerson(p.Steps[name])
		if vo.change != nil && !result.HasPassed() {
			if e, ok := waivingException(p, name, *vo.change, in.exceptions, match); ok {
				result.Waived = &StepWaived{Signer: e.Signer.ID, SignedAt: e.SignedAt, Expires: e.Expires}
			}
		}
		results[name] = result
	}
}
