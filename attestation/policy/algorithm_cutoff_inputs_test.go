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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/algpolicy"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
	"github.com/aflock-ai/rookery/attestation/policyinput"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

// p384HsecKey is an hsec step key on P-384, which the P-256 cutoff leaves
// live, so a verify decides only the policy input's signer.
func p384HsecKey(t *testing.T) hsecKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	v := cryptoutil.NewECDSAVerifier(&priv.PublicKey, crypto.SHA384)
	kid, err := v.KeyID()
	require.NoError(t, err)
	return hsecKey{signer: cryptoutil.NewECDSASigner(priv, crypto.SHA384), verifier: v, keyID: kid}
}

// p256Fixture is an invFixture on P-256, the algorithm the cutoff retires.
func p256Fixture(t *testing.T) *invFixture {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	v := cryptoutil.NewECDSAVerifier(&priv.PublicKey, crypto.SHA256)
	kid, err := v.KeyID()
	require.NoError(t, err)
	pemBytes, err := cryptoutil.PublicPemBytes(&priv.PublicKey)
	require.NoError(t, err)
	return &invFixture{signer: cryptoutil.NewECDSASigner(priv, crypto.SHA256), verifier: v, keyID: kid, pubPEM: string(pemBytes)}
}

// withStored records blob as the bytes env was read from.
func withStored(env source.StatementEnvelope, blob string) source.StatementEnvelope {
	s := evidenceseal.StoredOf([]byte(blob))
	env.Stored = &s
	return env
}

// inputRecords answers a record read per stored blob and counts the reads. A
// blob it does not name has no records.
type inputRecords struct {
	answers map[string]func() ([]evidenceseal.Countersignature, error)
	calls   atomic.Int64
}

func (r *inputRecords) read(_ context.Context, gitoid string) ([]evidenceseal.Countersignature, error) {
	r.calls.Add(1)
	for blob, answer := range r.answers {
		if evidenceseal.GitoidOf([]byte(blob)).String() == gitoid {
			return answer()
		}
	}
	return []evidenceseal.Countersignature{}, nil
}

func servedRecords(recs ...evidenceseal.Countersignature) func() ([]evidenceseal.Countersignature, error) {
	return func() ([]evidenceseal.Countersignature, error) { return recs, nil }
}

func failedRead(status string) func() ([]evidenceseal.Countersignature, error) {
	return func() ([]evidenceseal.Countersignature, error) {
		return nil, errors.New("archivista countersignatures: " + status)
	}
}

// retireP256 is the cutoff the issue states: --algorithm-retire-after
// ecdsa-p256-sha256=<past>, with the fixture's pinned countersign key. A nil
// records means there is no store.
func retireP256(f cutoffFixture, records *inputRecords) VerifyOption {
	c := AlgorithmCutoff{Policy: algpolicy.Policy{RetireAfter: map[string]time.Time{"ecdsa-p256-sha256": f.cutoff}},
		Pins: []string{f.pin}, Now: func() time.Time { return f.cutoff.Add(time.Hour) }}
	if records != nil {
		c.Records = records.read
	}
	return WithAlgorithmCutoff(c)
}

func piWaiverPolicy(t *testing.T, key hsecKey, w signerWorld) Policy {
	return piPolicy(t, key, w, func(doc map[string]any) {
		decStep(doc, "secrets")["waiver"] = map[string]any{
			"functionaries": []any{piPerson("alice@example.com"), piPerson("carol@example.com")}, "maxTtl": "24h"}
	})
}

func piAdditionPolicy(t *testing.T, key hsecKey, w signerWorld) Policy {
	return piPolicy(t, key, w, func(doc map[string]any) {
		decStep(doc, "secrets")["appliesTo"] = map[string]any{"class": "person-review"}
		decStep(doc, "secrets")["functionaries"] = []any{piPerson("alice@example.com")}
		doc["additions"] = map[string]any{"person-review": map[string]any{"requesters": []any{"self"}}}
	})
}

// requireCutoffOutcome holds a verify to "counted", "refused" (a denial: the
// records were read and do not carry the signer) or "no-verdict". effect is
// whether the input took effect (the step waived, the class's step run);
// verdict is the verify's, and verdictIfCounted the verdict it reaches when
// the input counts. A refused input takes no effect and leaves the other
// verdict.
func requireCutoffOutcome(t *testing.T, want string, effect, verdict, verdictIfCounted bool, err error) {
	t.Helper()
	switch want {
	case "counted":
		require.NoError(t, err)
		require.True(t, effect, "the input takes effect")
		require.Equal(t, verdictIfCounted, verdict)
	case "refused":
		require.NoError(t, err, "a refused input signer waives or adds nothing; it is not an error")
		require.False(t, effect, "the input takes no effect")
		require.Equal(t, !verdictIfCounted, verdict)
	case "no-verdict":
		require.Error(t, err)
		require.True(t, NoVerdict(err), "%v", err)
		require.ErrorIs(t, err, ErrCountersignUnread)
		require.False(t, verdict)
	}
}

// TestAlgorithmCutoffDecidesPolicyInputSigners runs the cutoff over a
// policy-exception's and a policy-addition's signer through Policy.Verify
// (#25877), from the attacker's side: a P-256 signer past its cutoff waives
// or adds only on a pinned record made before the cutoff over the exact
// stored bytes. A read record that does not carry it is a refusal; one that
// could not be read is no verdict; a signer without authority, or an input
// that could not count, reads no record.
func TestAlgorithmCutoffDecidesPolicyInputSigners(t *testing.T) { //nolint:funlen
	f, key, w := newCutoffFixture(t), p384HsecKey(t), newSignerWorld(t)
	before := f.cutoff.Add(-time.Second)
	alice := w.leaf(t, []string{"alice@example.com"}, "", "aal2")
	dave := w.leaf(t, []string{"dave@example.com"}, "", "aal2")
	pusher := w.leaf(t, nil, piPusher, "")
	other := w.leaf(t, nil, "spiffe://platform.example/tenant/t1/agent/other", "")
	const blob = "the input's stored bytes"
	covering := map[string]func() ([]evidenceseal.Countersignature, error){blob: servedRecords(f.record(t, f.cs, []byte(blob), before))}

	for _, tc := range []struct {
		name     string
		signer   cryptoutil.Verifier
		answers  map[string]func() ([]evidenceseal.Countersignature, error)
		noStore  bool
		noStored bool
		want     string
		reads    int64
	}{
		{name: "a covering record", answers: covering, want: "counted", reads: 1},
		{name: "no record", answers: map[string]func() ([]evidenceseal.Countersignature, error){blob: servedRecords()}, want: "refused", reads: 1},
		{name: "a record over other bytes", answers: map[string]func() ([]evidenceseal.Countersignature, error){blob: servedRecords(f.record(t, f.cs, []byte("other bytes"), before))}, want: "refused", reads: 1},
		{name: "a record by an unpinned key", answers: map[string]func() ([]evidenceseal.Countersignature, error){blob: servedRecords(f.record(t, f.other, []byte(blob), before))}, want: "refused", reads: 1},
		{name: "the delivery answered 403", answers: map[string]func() ([]evidenceseal.Countersignature, error){blob: failedRead("403")}, want: "no-verdict", reads: 1},
		{name: "the delivery answered 503", answers: map[string]func() ([]evidenceseal.Countersignature, error){blob: failedRead("503")}, want: "no-verdict", reads: 1},
		{name: "no store to read", noStore: true, want: "no-verdict"},
		{name: "a source that kept no digest of the stored bytes", answers: covering, noStored: true, want: "no-verdict"},
		{name: "a signer without authority reads no record", signer: dave, answers: map[string]func() ([]evidenceseal.Countersignature, error){blob: failedRead("503")}, want: "refused"},
	} {
		t.Run("exception: "+tc.name, func(t *testing.T) {
			signer := tc.signer
			if signer == nil {
				signer = alice
			}
			env := piException(t, hsecC, signer, piNow.Add(-time.Minute))
			if !tc.noStored {
				env = withStored(env, blob)
			}
			records := &inputRecords{answers: tc.answers}
			if tc.noStore {
				records = nil
			}
			ok, results, err := piVerify(t, key, piWaiverPolicy(t, key, w), []source.StatementEnvelope{env}, WithChange(piChange()), retireP256(f, records))
			requireCutoffOutcome(t, tc.want, results["secrets"].Waived != nil, ok, true, err)
			if records != nil {
				require.Equal(t, tc.reads, records.calls.Load(), "records are read once, and only for a signer that would count")
			}
		})
		t.Run("addition: "+tc.name, func(t *testing.T) {
			signer := tc.signer
			if signer == nil {
				signer = pusher
			} else {
				signer = other
			}
			env := piAddition(t, signer)
			if !tc.noStored {
				env = withStored(env, blob)
			}
			records := &inputRecords{answers: tc.answers}
			if tc.noStore {
				records = nil
			}
			ok, results, err := piVerify(t, key, piAdditionPolicy(t, key, w), []source.StatementEnvelope{env},
				WithClassScope(ClassScope{Classes: []string{}}), WithChange(piChange()), retireP256(f, records))
			_, added := results["secrets"]
			requireCutoffOutcome(t, tc.want, added, ok, false, err)
			if records != nil {
				require.Equal(t, tc.reads, records.calls.Load(), "records are read once, and only for a signer that would count")
			}
		})
	}

	// An exception past its maxTtl could not waive the step: its signer reads
	// no record, so an unreadable store cannot end the verify.
	t.Run("exception: one that could not waive reads no record", func(t *testing.T) {
		records := &inputRecords{answers: map[string]func() ([]evidenceseal.Countersignature, error){blob: failedRead("503")}}
		env := withStored(piException(t, hsecC, alice, piNow.Add(-25*time.Hour)), blob)
		ok, results, err := piVerify(t, key, piWaiverPolicy(t, key, w), []source.StatementEnvelope{env}, WithChange(piChange()), retireP256(f, records))
		requireCutoffOutcome(t, "refused", results["secrets"].Waived != nil, ok, true, err)
		require.Zero(t, records.calls.Load())
	})

	// An addition that turns on no step changes nothing, so its signer reads
	// no record, and an unreadable store (or none) leaves the verdict the
	// verify reaches without a cutoff: with no class scope every step runs;
	// a class the scope already holds is on; a class no step applies to
	// turns nothing on.
	noClassStep := piPolicy(t, key, w, func(doc map[string]any) {
		doc["additions"] = map[string]any{"person-review": map[string]any{"requesters": []any{"self"}}}
	})
	for name, verify := range map[string]struct {
		pol  Policy
		opts []VerifyOption
	}{
		"no class scope":             {noClassStep, nil},
		"a class already in scope":   {piAdditionPolicy(t, key, w), []VerifyOption{WithClassScope(ClassScope{Classes: []string{"person-review"}})}},
		"a class no step applies to": {noClassStep, []VerifyOption{WithClassScope(ClassScope{Classes: []string{}})}},
	} {
		t.Run("addition: "+name+" reads no record", func(t *testing.T) {
			env := withStored(piAddition(t, pusher), blob)
			wantOK, wantResults, err := piVerify(t, key, verify.pol, []source.StatementEnvelope{env}, append([]VerifyOption{WithChange(piChange())}, verify.opts...)...)
			require.NoError(t, err)
			for store, records := range map[string]*inputRecords{
				"the delivery answered 503": {answers: map[string]func() ([]evidenceseal.Countersignature, error){blob: failedRead("503")}},
				"no store to read":          nil,
			} {
				t.Run(store, func(t *testing.T) {
					opts := append([]VerifyOption{WithChange(piChange()), retireP256(f, records)}, verify.opts...)
					ok, results, err := piVerify(t, key, verify.pol, []source.StatementEnvelope{env}, opts...)
					require.NoError(t, err)
					require.Equal(t, wantOK, ok)
					require.ElementsMatch(t, stepNamesOf(wantResults), stepNamesOf(results))
					if records != nil {
						require.Zero(t, records.calls.Load())
					}
				})
			}
		})
	}
}

func stepNamesOf(m map[string]StepResult) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// Every exception that would waive a step is decided before one is picked
// (#25877): a covered exception listed first does not hide an eligible one
// whose records could not be read, and a read that answered keeps the
// covered one waiving in either order.
func TestAlgorithmCutoffDecidesEveryEligibleException(t *testing.T) {
	f, key, w := newCutoffFixture(t), p384HsecKey(t), newSignerWorld(t)
	before := f.cutoff.Add(-time.Second)
	alice := w.leaf(t, []string{"alice@example.com"}, "", "aal2")
	carol := w.leaf(t, []string{"carol@example.com"}, "", "aal2")
	byAlice := withStored(piException(t, hsecC, alice, piNow.Add(-time.Minute)), "alice's exception")
	byCarol := withStored(piException(t, hsecC, carol, piNow.Add(-time.Minute)), "carol's exception")
	for _, carolsRead := range []string{"503", "no record"} {
		for order, envs := range map[string][]source.StatementEnvelope{"covered first": {byAlice, byCarol}, "covered last": {byCarol, byAlice}} {
			t.Run(carolsRead+", "+order, func(t *testing.T) {
				answers := map[string]func() ([]evidenceseal.Countersignature, error){
					"alice's exception": servedRecords(f.record(t, f.cs, []byte("alice's exception"), before)),
					"carol's exception": servedRecords(),
				}
				want := "counted"
				if carolsRead == "503" {
					answers["carol's exception"], want = failedRead("503"), "no-verdict"
				}
				records := &inputRecords{answers: answers}
				ok, results, err := piVerify(t, key, piWaiverPolicy(t, key, w), envs, WithChange(piChange()), retireP256(f, records))
				requireCutoffOutcome(t, want, results["secrets"].Waived != nil, ok, true, err)
				require.Equal(t, int64(2), records.calls.Load(), "both eligible signers are decided")
			})
		}
	}
}

// A key id that carries a retired and a live signature has one set of
// timestamps (exceptionsOf reads them by key id): a time on the retired
// signature must not date the live one, whether or not the retired one has
// a waiver's authority (#25877).
func TestAlgorithmCutoffRefusesASharedKeyTime(t *testing.T) {
	f := newCutoffFixture(t)
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	live, err := cryptoutil.NewVerifierForAlgorithm("ecdsa-p384-sha384", &priv.PublicKey)
	require.NoError(t, err)
	retired, err := cryptoutil.NewVerifierForAlgorithm("ecdsa-p384-sha256", &priv.PublicKey)
	require.NoError(t, err)
	kid, err := live.KeyID()
	require.NoError(t, err)
	cc := piChange()
	pe := policyinput.PolicyException{Repo: cc.Repo, Head: cc.Head, Tree: cc.Tree, Base: cc.Base, Step: "secrets", Expires: piNow.Add(time.Hour)}
	p := Policy{Steps: map[string]Step{"secrets": {Name: "secrets", Waiver: &StepWaiver{MaxTTL: "24h", Functionaries: []Functionary{{}}}}}}
	envOf := func(vs ...cryptoutil.Verifier) source.StatementEnvelope {
		return withStored(source.StatementEnvelope{Verifiers: vs, VerifiedTimestampsByKeyID: map[string][]time.Time{kid: {piNow.Add(-time.Minute)}}}, "shared key")
	}
	isLive := func(_ Functionary, s InputSigner) bool {
		id, _ := cryptoutil.VerifiedAlgorithm(s.verifier)
		return id == "ecdsa-p384-sha384"
	}
	anyone := func(Functionary, InputSigner) bool { return true }
	vo := &verifyOptions{}
	WithAlgorithmCutoff(AlgorithmCutoff{Policy: algpolicy.Policy{RetireAfter: map[string]time.Time{"ecdsa-p384-sha256": f.cutoff}},
		Now: func() time.Time { return f.cutoff.Add(time.Hour) }})(vo)

	for name, match := range map[string]signerMatcher{"both have authority": anyone, "only the live one has authority": isLive} {
		t.Run(name, func(t *testing.T) {
			excs := exceptionsOf(envOf(live, retired), pe)
			require.Len(t, excs, 2)
			_, waived := waivingException(p, "secrets", cc, excs, match)
			require.True(t, waived, "without a cutoff the time counts")
			_, waived = waivingException(p, "secrets", cc, vo.cutoff.admitExceptions(context.Background(), p, "secrets", cc, excs, match), match)
			require.False(t, waived, "the live signature's time is ambiguous")
		})
	}
	alone := exceptionsOf(envOf(live), pe)
	require.Len(t, vo.cutoff.admitExceptions(context.Background(), p, "secrets", cc, alone, anyone), 1, "a live key id alone keeps its time")
}

// TestAlgorithmCutoffDecidesEverySignerPath lists every place the engine
// counts a signer and holds each to the cutoff: with no cutoff a P-256 signer
// counts there, and past the P-256 cutoff with no covering record it counts
// nowhere. A path added later belongs in this table.
func TestAlgorithmCutoffDecidesEverySignerPath(t *testing.T) { //nolint:funlen
	f, w := newCutoffFixture(t), newSignerWorld(t)
	ctx := context.Background()
	internal := func(opt VerifyOption) *algorithmCutoff {
		vo := &verifyOptions{}
		if opt != nil {
			opt(vo)
		}
		return vo.cutoff
	}
	withOpt := func(opt VerifyOption, opts ...VerifyOption) []VerifyOption {
		if opt != nil {
			opts = append(opts, opt)
		}
		return opts
	}
	retiredFn := []Functionary{{Type: "publickey", PublicKeyID: f.retiredID}}
	for _, path := range []struct {
		name   string
		counts func(t *testing.T, cutoff VerifyOption) bool
	}{
		{"a step's collection (triageOne)", func(t *testing.T, cutoff VerifyOption) bool {
			step := Step{Name: "build", Functionaries: retiredFn}
			_, rejected := step.triageOne(ctx, internal(cutoff), f.collection(f.stored, f.retired), nil)
			return rejected == nil
		}},
		{"an external attestation candidate (admitCandidate)", func(t *testing.T, cutoff VerifyOption) bool {
			env := withStored(mkExternalEnvelope(t, cutoffExternalType, []byte(`{}`), f.retired), "external")
			p := Policy{Expires: futureExpiry(), Steps: map[string]Step{}, ExternalAttestations: map[string]ExternalAttestation{
				"ext": {Name: "ext", PredicateType: cutoffExternalType, Required: true, Functionaries: retiredFn,
					RegoPolicies: []RegoPolicy{{Module: regoAccept, Name: "accept.rego"}}}}}
			src := &stepAwareVerifiedSource{byPredicate: map[string][]source.StatementEnvelope{cutoffExternalType: {env}}}
			pass, _, _, err := p.VerifyWithExternals(ctx, withOpt(cutoff, WithVerifiedSource(src), WithSubjectDigests([]string{"sha256:artifact"}))...)
			return pass && err == nil
		}},
		{"a related statement (signedByFunctionary)", func(t *testing.T, cutoff VerifyOption) bool {
			env := withStored(mkExternalEnvelope(t, cutoffExternalType, []byte(`{}`), f.retired), "related")
			return signedByFunctionary(ctx, internal(cutoff), env, cutoffExternalType, retiredFn, nil)
		}},
		{"a subjectFrom build (subjectFromSearch)", func(t *testing.T, cutoff VerifyOption) bool {
			scanner, builder := newInvFixture(t), p256Fixture(t)
			pass, _, _, err := sfVerify(t, scanner, builder, sfRun{
				corpus:    []source.CollectionEnvelope{sfScan(t, scanner, "scan-1", sfTrusted, 0), sfBuild(t, builder, "build-1", sfBuildName, sfRoot, sfMain, map[string]string{"jade": sfTrusted})},
				reachable: map[string]bool{sfMain: true},
				opts:      withOpt(cutoff),
			})
			return pass && err == nil
		}},
		{"a policy-exception (applyWaivers)", func(t *testing.T, cutoff VerifyOption) bool {
			key := p384HsecKey(t)
			env := withStored(piException(t, hsecC, w.leaf(t, []string{"alice@example.com"}, "", "aal2"), piNow.Add(-time.Minute)), "exception")
			ok, results, err := piVerify(t, key, piWaiverPolicy(t, key, w), []source.StatementEnvelope{env}, withOpt(cutoff, WithChange(piChange()))...)
			return err == nil && ok && results["secrets"].Waived != nil
		}},
		{"a policy-addition (scopeWithAdditions)", func(t *testing.T, cutoff VerifyOption) bool {
			key := p384HsecKey(t)
			env := withStored(piAddition(t, w.leaf(t, nil, piPusher, "")), "addition")
			ok, results, err := piVerify(t, key, piAdditionPolicy(t, key, w), []source.StatementEnvelope{env},
				withOpt(cutoff, WithClassScope(ClassScope{Classes: []string{}}), WithChange(piChange()))...)
			_, added := results["secrets"]
			return err == nil && !ok && added
		}},
	} {
		t.Run(path.name, func(t *testing.T) {
			require.True(t, path.counts(t, nil), "without a cutoff the P-256 signer counts here")
			require.False(t, path.counts(t, retireP256(f, &inputRecords{})), "past the cutoff with no covering record it must not count")
		})
	}
}
