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
	"slices"
	"sort"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// The decision rules for policy-addition and policy-exception attestations,
// as formal/policy-exceptions (PolicyExceptions/Model.lean) states them:
// addValid, requested, exceptionValid, waived, needsPerson and evaluate.
// TestFormalDifferentialPolicyExceptions holds these functions to the
// model's generated table.

// ChangeContext is the change under evaluation, as the caller observed it.
type ChangeContext struct {
	// Repo is the repository, github.com/<owner>/<name>; with Head, Tree and
	// Base it makes the change subject a policy-exception names.
	Repo string
	// Head, Tree and Base are the full commit, tree and base ids an exception
	// must name exactly.
	Head, Tree, Base string
	// Lineage is every commit in base..head, head included. An addition counts
	// only for a commit listed here.
	Lineage []string
	// LineageGitoids maps each Lineage commit to the sha256 gitoid of its
	// commit object, the digest a policy-addition's commit subject carries.
	LineageGitoids map[string]string
	// Pusher is the identity of the agent that pushed the change (its
	// certificate's URI SAN). A "self" requester means this signer.
	Pusher string
	// PusherOwner is the person who owns that agent (an email). A waiver with
	// separate refuses an exception this person signed.
	PusherOwner string
	// Now is the time the evaluation runs at. Verify sets it to its own
	// clock; a value passed to WithChange is ignored.
	Now time.Time
}

// InputSigner is the signer of a policy input as the verifier read it from
// the signature: never a field of the statement.
type InputSigner struct {
	// ID is the email of a person, or the URI (or key id) of a machine.
	ID string
	// Person is true when the leaf states an assurance level of aal2 or
	// above, which only a person's sign-in carries.
	Person bool

	// verifier is the verified signature's verifier; Verify matches it
	// against a functionary's constraints. Nil outside Verify.
	verifier cryptoutil.Verifier
}

// VerifiedAddition is a policy-addition statement whose signature verified.
type VerifiedAddition struct {
	Class  string
	Commit string
	Signer InputSigner

	// signed is where Verify read the signature; nil outside Verify.
	signed *inputSignature
}

// VerifiedException is a policy-exception statement whose signature
// verified. SignedAt is the timestamp authority's time, never a field.
type VerifiedException struct {
	Step, Head, Tree, Base string
	Signer                 InputSigner
	SignedAt, Expires      time.Time

	// signed is where Verify read the signature; nil outside Verify.
	signed *inputSignature
}

// signerMatcher reports whether a signer satisfies a functionary. Verify
// supplies one that checks the signer's certificate against the
// functionary's constraints.
type signerMatcher func(f Functionary, s InputSigner) bool

func anyMatch(fs []Functionary, s InputSigner, match signerMatcher) bool {
	return slices.ContainsFunc(fs, func(f Functionary) bool { return match(f, s) })
}

// additionValid is the model's addValid: the commit is in the change, and the
// signer is the pushing agent (for "self") or a functionary the class names.
func additionValid(p Policy, cc ChangeContext, r VerifiedAddition, match signerMatcher) bool {
	menu, ok := p.Additions[r.Class]
	if !ok || !slices.Contains(cc.Lineage, r.Commit) {
		return false
	}
	if slices.Contains(menu.Requesters, RequesterSelf) && !r.Signer.Person && r.Signer.ID == cc.Pusher {
		return true
	}
	return anyMatch(menu.Functionaries, r.Signer, match)
}

// requestedClasses is the model's requested: the classes valid additions add.
func requestedClasses(p Policy, cc ChangeContext, adds []VerifiedAddition, match signerMatcher) []string {
	var out []string
	for _, r := range adds {
		if additionValid(p, cc, r, match) && !slices.Contains(out, r.Class) {
			out = append(out, r.Class)
		}
	}
	sort.Strings(out)
	return out
}

// exceptionValid is the model's exceptionValid.
func exceptionValid(cc ChangeContext, w StepWaiver, e VerifiedException, match signerMatcher) bool {
	ttl, err := time.ParseDuration(w.MaxTTL)
	if err != nil || ttl <= 0 {
		return false
	}
	return anyMatch(w.Functionaries, e.Signer, match) &&
		e.Head == cc.Head && e.Tree == cc.Tree && e.Base == cc.Base &&
		cc.Now.Before(e.Expires) &&
		cc.Now.Before(e.SignedAt.Add(ttl)) &&
		!e.SignedAt.After(cc.Now) &&
		(!w.Separate || (cc.PusherOwner != "" && e.Signer.ID != cc.PusherOwner))
}

// waivingException is the model's waived: the first exception that waives the
// named step, if the step declares a waiver.
func waivingException(p Policy, step string, cc ChangeContext, excs []VerifiedException, match signerMatcher) (VerifiedException, bool) {
	st, ok := p.Steps[step]
	if !ok || st.Waiver == nil {
		return VerifiedException{}, false
	}
	for _, e := range excs {
		if e.Step == step && exceptionValid(cc, *st.Waiver, e, match) {
			return e, true
		}
	}
	return VerifiedException{}, false
}

// stepNeedsPerson is the model's needsPerson: the step names functionaries
// and every one is a person (pins an assurance level of aal2 or above).
func stepNeedsPerson(st Step) bool {
	if len(st.Functionaries) == 0 {
		return false
	}
	for _, f := range st.Functionaries {
		if minAssuranceRanks[f.CertConstraint.MinAssuranceLevel] < minAssuranceRanks["aal2"] {
			return false
		}
	}
	return true
}

// The verdicts of a policy evaluation that reads policy inputs.
const (
	VerdictAllow             = "allow"
	VerdictHeld              = "held"
	VerdictRefusedMissing    = "refused-missing"
	VerdictRefusedIncomplete = "refused-incomplete"
)

// Decision is the model's Verdict: allow; held, waiting for a person on the
// named steps; refused, naming the steps a machine can still supply; or
// refused because the change list was incomplete, so no person is asked on a
// guess.
type Decision struct {
	Verdict string   `json:"verdict"`
	Steps   []string `json:"steps"`
}

// decide is the model's evaluate over the failing steps: the required steps
// (sorted) that are neither satisfied nor waived.
func decide(p Policy, failing []string, incomplete bool) Decision {
	if len(failing) == 0 {
		return Decision{Verdict: VerdictAllow, Steps: []string{}}
	}
	var machine []string
	for _, name := range failing {
		if !stepNeedsPerson(p.Steps[name]) {
			machine = append(machine, name)
		}
	}
	switch {
	case len(machine) > 0:
		return Decision{Verdict: VerdictRefusedMissing, Steps: machine}
	case incomplete:
		return Decision{Verdict: VerdictRefusedIncomplete, Steps: []string{}}
	default:
		return Decision{Verdict: VerdictHeld, Steps: failing}
	}
}
