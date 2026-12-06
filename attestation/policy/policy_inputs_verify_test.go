// jade:ring local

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
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/policyinput"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

// piSource is the hsec fixture source plus bare policy-input statements,
// matched by predicate type and subject digest as a real source matches them.
type piSource struct {
	*hsecSource
	envs []source.StatementEnvelope
	// exceptionsErr, when set, fails every policy-exception search.
	exceptionsErr error
}

func (s piSource) SearchByPredicateType(_ context.Context, types, digests []string) ([]source.StatementEnvelope, error) {
	if s.exceptionsErr != nil && slices.Contains(types, policyinput.PolicyExceptionType) {
		return nil, s.exceptionsErr
	}
	var out []source.StatementEnvelope
	for _, env := range s.envs {
		var st struct {
			PredicateType string `json:"predicateType"`
			Subject       []struct {
				Digest map[string]string `json:"digest"`
			} `json:"subject"`
		}
		if json.Unmarshal(env.Envelope.Payload, &st) != nil || !slices.Contains(types, st.PredicateType) {
			continue
		}
		if slices.ContainsFunc(st.Subject, func(sub struct {
			Digest map[string]string `json:"digest"`
		}) bool {
			return slices.Contains(digests, sub.Digest["sha256"])
		}) {
			out = append(out, env)
		}
	}
	return out, nil
}

const (
	piRepo   = "github.com/acme/api"
	piBase   = "1111111111111111111111111111111111111111"
	piTree   = "2222222222222222222222222222222222222222"
	piPusher = "spiffe://platform.example/tenant/t1/agent/a1"
	piOwner  = "bob@example.com"
	piGitoid = "abababababababababababababababababababababababababababababababab"
)

var piNow = time.Now().Truncate(time.Second)

func piChange() ChangeContext {
	return ChangeContext{Repo: piRepo, Head: hsecC, Tree: piTree, Base: piBase, Lineage: []string{hsecC},
		LineageGitoids: map[string]string{hsecC: piGitoid}, Pusher: piPusher, PusherOwner: piOwner, Now: piNow}
}

func piEnvelope(t *testing.T, payload map[string]any, signer cryptoutil.Verifier, signedAt time.Time) source.StatementEnvelope {
	t.Helper()
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	kid, err := signer.KeyID()
	require.NoError(t, err)
	return source.StatementEnvelope{Envelope: dsse.Envelope{Payload: raw}, Verifiers: []cryptoutil.Verifier{signer},
		VerifiedTimestampsByKeyID: map[string][]time.Time{kid: {signedAt}}}
}

func piStatement(predicateType string, predicate map[string]any, subjects ...map[string]any) map[string]any {
	subs := make([]any, 0, len(subjects))
	for _, s := range subjects {
		subs = append(subs, s)
	}
	return map[string]any{"_type": "https://in-toto.io/Statement/v1", "subject": subs,
		"predicateType": predicateType, "predicate": predicate}
}

func piSubject(name, digest string) map[string]any {
	return map[string]any{"name": name, "digest": map[string]any{"sha256": digest}}
}

func piException(t *testing.T, head string, signer cryptoutil.Verifier, signedAt time.Time) source.StatementEnvelope {
	return piExceptionIn(t, piRepo, piRepo, head, signer, signedAt)
}

// piExceptionIn names repo in the predicate and subjectRepo in the change
// subject's digest.
func piExceptionIn(t *testing.T, repo, subjectRepo, head string, signer cryptoutil.Verifier, signedAt time.Time) source.StatementEnvelope {
	t.Helper()
	digest, err := policyinput.ChangeDigest(subjectRepo, head, piTree, piBase)
	require.NoError(t, err)
	pred := map[string]any{"repo": repo, "head": head, "tree": piTree, "base": piBase, "step": "secrets",
		"expires": piNow.Add(time.Hour).UTC().Format(time.RFC3339), "content": "digests"}
	return piEnvelope(t, piStatement(policyinput.PolicyExceptionType, pred,
		piSubject("change:c1", digest), piSubject("request:5b1f0c2a-0000-5000-8000-000000000000", strings.Repeat("c", 64))),
		signer, signedAt)
}

func piAddition(t *testing.T, signer cryptoutil.Verifier) source.StatementEnvelope {
	return piAdditionFor(t, signer, piGitoid)
}

func piAdditionFor(t *testing.T, signer cryptoutil.Verifier, gitoid string) source.StatementEnvelope {
	t.Helper()
	pred := map[string]any{"class": "person-review", "content": "digests"}
	return piEnvelope(t, piStatement(policyinput.PolicyAdditionType, pred, piSubject("commit:"+hsecC, gitoid)), signer, piNow)
}

func piPerson(email string) map[string]any {
	return map[string]any{"type": "root", "certConstraint": map[string]any{
		"commonname": "*", "roots": []any{"people"}, "emails": []any{email}, "minassurancelevel": "aal2"}}
}

// piPolicy is the hsec policy as v0.4 with a people root, plus edit.
func piPolicy(t *testing.T, key hsecKey, w signerWorld, edit func(map[string]any)) Policy {
	t.Helper()
	raw := decPolicyJSON(t, key.keyID, func(doc map[string]any) {
		doc["roots"] = map[string]any{"people": map[string]any{"certificate": w.pem}}
		edit(doc)
	})
	return decode(t, decTypeV04, raw)
}

func piVerify(t *testing.T, key hsecKey, pol Policy, envs []source.StatementEnvelope, opts ...VerifyOption) (bool, map[string]StepResult, error) {
	t.Helper()
	src := piSource{hsecSource: newHsecSource(key.verifier, "C-build"), envs: envs}
	all := append([]VerifyOption{WithVerifiedSource(src), WithSubjectDigests([]string{hsecC})}, opts...)
	return pol.Verify(context.Background(), all...)
}

func TestVerifyWaivesAFailingStepWithAValidException(t *testing.T) {
	key, w := newHsecKey(t), newSignerWorld(t)
	pol := piPolicy(t, key, w, func(doc map[string]any) {
		decStep(doc, "secrets")["waiver"] = map[string]any{
			"functionaries": []any{piPerson("alice@example.com"), piPerson(piOwner)}, "maxTtl": "24h", "separate": true}
	})
	alice := w.leaf(t, []string{"alice@example.com"}, "", "aal2")
	bob := w.leaf(t, []string{piOwner}, "", "aal2")
	agent := w.leaf(t, nil, piPusher, "")

	// No exception: the secrets evidence is missing, the policy fails.
	ok, results, err := piVerify(t, key, pol, nil, WithChange(piChange()))
	require.NoError(t, err)
	require.False(t, ok)
	require.Nil(t, results["secrets"].Waived)

	ok, results, err = piVerify(t, key, pol, []source.StatementEnvelope{piException(t, hsecC, alice, piNow.Add(-time.Minute))},
		WithChange(piChange()))
	require.NoError(t, err)
	require.True(t, ok, "alice's exception for this exact change waives secrets")
	require.NotNil(t, results["secrets"].Waived)
	require.Equal(t, "alice@example.com", results["secrets"].Waived.Signer)
	require.Empty(t, results["secrets"].Passed, "a waived step is not a passed one")
	require.True(t, results["secrets"].NeedsPerson == false, "secrets names a key, not a person")

	for name, envs := range map[string][]source.StatementEnvelope{
		"the pusher's owner, separate": {piException(t, hsecC, bob, piNow.Add(-time.Minute))},
		"an agent":                     {piException(t, hsecC, agent, piNow.Add(-time.Minute))},
		"another head":                 {piException(t, strings.Repeat("9", 40), alice, piNow.Add(-time.Minute))},
		// A fork shares the head, tree and base: the repo binds the exception.
		"a fork, same commits":   {piExceptionIn(t, "github.com/fork/api", "github.com/fork/api", hsecC, alice, piNow.Add(-time.Minute))},
		"subject and repo split": {piExceptionIn(t, "github.com/fork/api", piRepo, hsecC, alice, piNow.Add(-time.Minute))},
		// Verify's clock, not piNow: the package's tests run for minutes.
		"signed after now":        {piException(t, hsecC, alice, time.Now().Add(30*time.Minute))},
		"signed past the 24h cap": {piException(t, hsecC, alice, piNow.Add(-25*time.Hour))},
	} {
		t.Run(name, func(t *testing.T) {
			ok, results, err := piVerify(t, key, pol, envs, WithChange(piChange()))
			require.NoError(t, err)
			require.False(t, ok)
			require.Nil(t, results["secrets"].Waived)
		})
	}
	// Without the change, nothing binds an exception to it: no waiver.
	ok, _, err = piVerify(t, key, pol, []source.StatementEnvelope{piException(t, hsecC, alice, piNow.Add(-time.Minute))})
	require.NoError(t, err)
	require.False(t, ok)

	// Verify judges at its own clock: a change that claims an earlier time
	// does not revive an exception past its maxTtl.
	earlier := piChange()
	earlier.Now = piNow.Add(-2 * time.Hour)
	ok, _, err = piVerify(t, key, pol, []source.StatementEnvelope{piException(t, hsecC, alice, piNow.Add(-25*time.Hour))},
		WithChange(earlier))
	require.NoError(t, err)
	require.False(t, ok)

	// A change and exception for another head than the verified subject:
	// refused before any evidence is read.
	other := piChange()
	other.Head = strings.Repeat("9", 40)
	_, _, err = piVerify(t, key, pol, []source.StatementEnvelope{piException(t, other.Head, alice, piNow.Add(-time.Minute))},
		WithChange(other))
	requireRefused(t, err, ReasonChangeNotSubject)

	// cilock and the platform seed a commit as its match key (sha1:<id>):
	// that names the head as well as the bare id does.
	require.True(t, changeIsSubject([]string{"sha1:" + hsecC}, hsecC))
	require.True(t, changeIsSubject([]string{hsecC}, hsecC))
	require.False(t, changeIsSubject([]string{"gitoid:sha1:" + hsecC}, hsecC), "a gitoid is not the commit id")
	require.False(t, changeIsSubject([]string{"sha1:" + hsecC}, ""))
}

// A waiver on a step the class scope leaves out reads no exceptions: a
// failing exception search cannot fail the in-scope steps.
func TestVerifyReadsExceptionsOnlyForScopedSteps(t *testing.T) {
	key, w := newHsecKey(t), newSignerWorld(t)
	pol := piPolicy(t, key, w, func(doc map[string]any) {
		decStep(doc, "secrets")["appliesTo"] = map[string]any{"class": "person-review"}
		decStep(doc, "secrets")["waiver"] = map[string]any{"functionaries": []any{piPerson("alice@example.com")}, "maxTtl": "24h"}
	})
	src := piSource{hsecSource: newHsecSource(key.verifier, "C-build"), exceptionsErr: errors.New("archive down")}
	verify := func(scope ClassScope) error {
		_, _, err := pol.Verify(context.Background(), WithVerifiedSource(src), WithSubjectDigests([]string{hsecC}),
			WithClassScope(scope), WithChange(piChange()))
		return err
	}
	require.NoError(t, verify(ClassScope{Classes: []string{}}))
	require.ErrorContains(t, verify(ClassScope{Classes: []string{"person-review"}}), "archive down")
}

func TestVerifyReadsAdditionsIntoTheClassScope(t *testing.T) {
	key, w := newHsecKey(t), newSignerWorld(t)
	pol := piPolicy(t, key, w, func(doc map[string]any) {
		decStep(doc, "secrets")["appliesTo"] = map[string]any{"class": "person-review"}
		decStep(doc, "secrets")["functionaries"] = []any{piPerson("alice@example.com")}
		doc["additions"] = map[string]any{"person-review": map[string]any{"requesters": []any{"self"}}}
	})
	pusher := w.leaf(t, nil, piPusher, "")
	other := w.leaf(t, nil, "spiffe://platform.example/tenant/t1/agent/other", "")
	scope := WithClassScope(ClassScope{Classes: []string{}})

	ok, results, err := piVerify(t, key, pol, nil, scope, WithChange(piChange()))
	require.NoError(t, err)
	require.True(t, ok, "nobody asked for a person review")
	require.NotContains(t, results, "secrets")

	ok, results, err = piVerify(t, key, pol, []source.StatementEnvelope{piAddition(t, pusher)}, scope, WithChange(piChange()))
	require.NoError(t, err)
	require.False(t, ok, "the pusher's addition turns on the person step")
	require.Contains(t, results, "secrets")
	require.True(t, results["secrets"].NeedsPerson)

	ok, _, err = piVerify(t, key, pol, []source.StatementEnvelope{piAddition(t, other)}, scope, WithChange(piChange()))
	require.NoError(t, err)
	require.True(t, ok, "another agent cannot add a step to this change")

	// The commit subject must carry that commit's own gitoid: naming the head
	// with another lineage commit's digest adds nothing.
	twoCommits := piChange()
	twoCommits.Lineage = append(twoCommits.Lineage, strings.Repeat("4", 40))
	twoCommits.LineageGitoids[strings.Repeat("4", 40)] = strings.Repeat("cd", 32)
	ok, _, err = piVerify(t, key, pol, []source.StatementEnvelope{piAdditionFor(t, pusher, strings.Repeat("cd", 32))},
		scope, WithChange(twoCommits))
	require.NoError(t, err)
	require.True(t, ok, "a commit subject bound to another commit's object adds nothing")

	// A lineage commit without its gitoid cannot be searched: refused, never
	// skipped.
	missing := piChange()
	missing.Lineage = append(missing.Lineage, strings.Repeat("5", 40))
	_, _, err = piVerify(t, key, pol, []source.StatementEnvelope{piAddition(t, pusher)}, scope, WithChange(missing))
	requireRefused(t, err, ReasonLineageIncomplete)

	// A lineage that leaves out the head cannot read the head's additions.
	noHead := piChange()
	noHead.Lineage = []string{strings.Repeat("6", 40)}
	noHead.LineageGitoids = map[string]string{strings.Repeat("6", 40): strings.Repeat("ef", 32)}
	_, _, err = piVerify(t, key, pol, []source.StatementEnvelope{piAddition(t, pusher)}, scope, WithChange(noHead))
	requireRefused(t, err, ReasonLineageIncomplete)

	// The menu cannot be read without the change: refused, never skipped.
	_, _, err = piVerify(t, key, pol, []source.StatementEnvelope{piAddition(t, pusher)}, scope)
	requireRefused(t, err, ReasonAdditionsNeedChange)
}
