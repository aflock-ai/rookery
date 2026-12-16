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
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/algpolicy"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

// tentativeSource is stepAwareVerifiedSource that can look producers up, so
// a verify over it runs chained reach and with it the tentative-consumer
// search, and that counts the searches per step. Each search returns a fresh
// slice, as a real source decodes afresh: the batch path writes each triaged
// collection, its refused signers gone, back into the slice it was given, and
// the tentative search would otherwise meet no retired signer at all.
type tentativeSource struct {
	*stepAwareVerifiedSource
	searches map[string]int
}

func (s *tentativeSource) Search(ctx context.Context, step string, digests, atts []string) ([]source.CollectionVerificationResult, error) {
	s.searches[step]++
	cvrs, err := s.stepAwareVerifiedSource.Search(ctx, step, digests, atts)
	return append([]source.CollectionVerificationResult(nil), cvrs...), err
}

func (*tentativeSource) ProducerSubjects(context.Context, string, []source.ProducerLeaf) ([]string, error) {
	return nil, nil
}

// tentativePolicy is the F34 shape under a cutoff: push reads build's record
// (attestationsFrom) and consumed what build produced (artifactsFrom), so
// push's candidates are searched again as tentative consumers. Push trusts a
// live signer and a retired one.
func tentativePolicy(f cutoffFixture) Policy {
	return Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, Steps: map[string]Step{
		"build": {Name: "build", Attestations: []Attestation{{Type: gitAttestationType}},
			Functionaries: []Functionary{{Type: "publickey", PublicKeyID: f.liveID}}},
		"push": {Name: "push", Attestations: []Attestation{{Type: gitAttestationType}},
			ArtifactsFrom: []string{"build"}, AttestationsFrom: []string{"build"},
			Functionaries: []Functionary{{Type: "publickey", PublicKeyID: f.liveID}, {Type: "publickey", PublicKeyID: f.retiredID}}},
	}}
}

// tentativeCutoff is the cutoff every case runs under: R's algorithm is
// retired, and each read fails (503) except for the collections named in
// noRecord, which are served with no record, so R is denied there.
func tentativeCutoff(f cutoffFixture, reads *int, noRecord []string) VerifyOption {
	return WithAlgorithmCutoff(AlgorithmCutoff{
		Policy: algpolicy.Policy{RetireAfter: map[string]time.Time{"ecdsa-p256-sha256": f.cutoff}},
		Pins:   []string{f.pin},
		Records: func(_ context.Context, gitoid string) ([]evidenceseal.Countersignature, error) {
			*reads++
			for _, ref := range noRecord {
				if evidenceseal.StoredOf([]byte(ref)).Gitoid.String() == gitoid {
					return nil, nil
				}
			}
			return nil, errors.New("archivista countersignatures: 503")
		},
		Now: func() time.Time { return f.cutoff.Add(time.Hour) },
	})
}

// The tentative-consumer search settles the unread refusals it holds
// (#25898). The value space: R alone or beside the live signer L; R's record
// read (served with none, so a denial) or unread (503); the collection bound
// to the evaluated commit, to another, to none, or the verify bound to no
// commit at all. Only an unread record on a collection the commit binding
// keeps may stop the verify: one for another commit never names a producer
// seed, so its record cannot change the verdict. Each case is decided
// twice: by the tentative search alone (tentativeConsumers), where dropping
// the settle loses the in-scope refusals and settling without the binding
// notes the out-of-scope ones, and by the whole verify, where the step's own
// search has settled the same candidates first.
func TestAlgorithmCutoffTentativeConsumerSettle(t *testing.T) { //nolint:funlen
	f := newCutoffFixture(t)
	L, R := f.live, f.retired
	push := func(ref, commit string, vs ...cryptoutil.Verifier) source.CollectionVerificationResult {
		return scopeCVR(ref, "push", commit, []string{scopeArtifact}, vs...)
	}
	for _, tc := range []struct {
		name        string
		unbound     bool // no WithCommitBinding
		collections []source.CollectionVerificationResult
		noRecord    []string
		unread      bool     // the verify ends with ErrCountersignUnread
		denied      bool     // no push collection of the evaluated commit is admitted: the verify refuses
		consumers   []string // the tentative consumers returned
	}{
		// Unread, in scope: the refusal stands.
		{name: "unread, evaluated commit, retired alone", unread: true,
			collections: []source.CollectionVerificationResult{push("same", scopeCommit, R)}},
		{name: "unread, evaluated commit, live and retired", unread: true, consumers: []string{"same"},
			collections: []source.CollectionVerificationResult{push("same", scopeCommit, L, R)}},
		{name: "unread, no commit binding", unbound: true, unread: true,
			collections: []source.CollectionVerificationResult{push("any", scopeOtherCommit, R)}},
		{name: "unread, out of scope beside one in scope", unread: true, consumers: []string{"live"},
			collections: []source.CollectionVerificationResult{push("old", scopeOtherCommit, R), push("live", scopeCommit, L), push("same", scopeCommit, R)}},
		// Unread, out of scope: the verdict stands.
		{name: "unread, another commit, retired alone", denied: true,
			collections: []source.CollectionVerificationResult{push("old", scopeOtherCommit, R)}},
		{name: "unread, another commit, live and retired", denied: true,
			collections: []source.CollectionVerificationResult{push("old", scopeOtherCommit, L, R)}},
		{name: "unread, empty commithash", denied: true,
			collections: []source.CollectionVerificationResult{push("old", "", R)}},
		{name: "unread, another commit beside live evidence", consumers: []string{"live"},
			collections: []source.CollectionVerificationResult{push("live", scopeCommit, L), push("old", scopeOtherCommit, R)}},
		// Read: a denial, never no verdict, in scope or out.
		{name: "read, evaluated commit, retired alone", denied: true, noRecord: []string{"same"},
			collections: []source.CollectionVerificationResult{push("same", scopeCommit, R)}},
		{name: "read, evaluated commit, live and retired", noRecord: []string{"same"}, consumers: []string{"same"},
			collections: []source.CollectionVerificationResult{push("same", scopeCommit, L, R)}},
		{name: "read, another commit", denied: true, noRecord: []string{"old"},
			collections: []source.CollectionVerificationResult{push("old", scopeOtherCommit, R)}},
	} {
		opts := func(src source.VerifiedSourcer, reads *int) []VerifyOption {
			o := []VerifyOption{WithVerifiedSource(src), WithSubjectDigests([]string{"sha256:" + scopeArtifact}), tentativeCutoff(f, reads, tc.noRecord)}
			if !tc.unbound {
				o = append(o, WithCommitBinding(scopeCommit))
			}
			return o
		}
		// A fresh slice per run: triage writes each collection back.
		corpus := func() *stepAwareVerifiedSource {
			return &stepAwareVerifiedSource{byStep: map[string][]source.CollectionVerificationResult{
				"build": {scopeCVR("build-1", "build", scopeCommit, []string{scopeArtifact}, L)},
				"push":  append([]source.CollectionVerificationResult(nil), tc.collections...),
			}}
		}
		t.Run(tc.name+"/tentative search", func(t *testing.T) {
			p := tentativePolicy(f)
			reads := 0
			vo := &verifyOptions{}
			for _, o := range opts(corpus(), &reads) {
				o(vo)
			}
			got, err := p.tentativeConsumers(context.Background(), vo, nil, p.Steps["push"])
			require.NoError(t, err)
			require.NotZero(t, reads, "the retired signer's records were never read")
			refs := make([]string, 0, len(got))
			for _, pc := range got {
				refs = append(refs, pc.Collection.Reference)
			}
			require.ElementsMatch(t, tc.consumers, refs)
			if tc.unread {
				require.ErrorIs(t, vo.cutoff.unreadRefusal(), ErrCountersignUnread)
				return
			}
			require.NoError(t, vo.cutoff.unreadRefusal())
		})
		t.Run(tc.name+"/verify", func(t *testing.T) {
			src := &tentativeSource{stepAwareVerifiedSource: corpus(), searches: map[string]int{}}
			reads := 0
			pass, _, err := tentativePolicy(f).Verify(context.Background(), opts(src, &reads)...)
			require.NotZero(t, reads, "the retired signer's records were never read")
			require.GreaterOrEqual(t, src.searches["push"], 2, "the tentative-consumer search never ran")
			if tc.unread {
				require.True(t, NoVerdict(err), "%v", err)
				require.ErrorIs(t, err, ErrCountersignUnread)
				return
			}
			require.False(t, NoVerdict(err), "%v", err)
			require.NotErrorIs(t, err, ErrCountersignUnread)
			if tc.denied {
				require.False(t, pass, "push has no admitted collection of the evaluated commit")
			}
		})
	}
}

// admitsBeside answers what classifyAdmission over a copy of the guard with
// the candidate counted answers, without touching the guard (#25898). Over
// every guard of up to three counted candidates drawn from a pool that
// reaches the closure through one digest, two, a shared one or none, both
// limits, with and without the bound-commit exemption, and with required
// types every candidate, none or some carry: an uncounted candidate beside
// a digest at the limit must not push it over.
func TestFanoutTrackerAdmitsBesideMatchesACountedCopy(t *testing.T) {
	// A collection on the shared digest that carries no attestation, so a
	// required type leaves it uncounted.
	untyped := scopeCVR("s-untyped", "build", scopeCommit, []string{scopeShared})
	untyped.Collection.Attestations = nil
	pool := []source.CollectionEnvelope{
		scopeCVR("a", "build", scopeCommit, []string{scopeArtifact}).CollectionEnvelope,
		scopeCVR("s", "build", scopeCommit, []string{scopeShared}).CollectionEnvelope,
		scopeCVR("as", "build", scopeCommit, []string{scopeArtifact, scopeShared}).CollectionEnvelope,
		scopeCVR("o", "build", scopeCommit, []string{scopeOutside}).CollectionEnvelope,
		untyped.CollectionEnvelope,
	}
	var held [][]int
	var grow func(prefix []int)
	grow = func(prefix []int) {
		held = append(held, prefix)
		if len(prefix) == 3 {
			return
		}
		for i := range pool {
			grow(append(append([]int(nil), prefix...), i))
		}
	}
	grow(nil)
	closure := []string{"sha256:" + scopeArtifact, "sha256:" + scopeShared}
	seen := map[bool]int{}
	exempted := 0
	for _, limit := range []int{1, 2} {
		for _, bound := range []string{"", scopeShared} {
			for _, required := range [][]string{nil, {gitAttestationType}, {"https://example.com/absent/v1"}} {
				for _, h := range held {
					ft := newFanoutTracker(closure, limit, bound, required)
					for _, i := range h {
						ft.add(pool[i])
					}
					before := maps.Clone(ft.fanout)
					for ci, ce := range pool {
						for _, extra := range []bool{false, true} {
							want := ft
							if extra {
								want = ft.clone()
								want.add(ce)
							}
							admitted, _ := classifyAdmission(closureIntersectOne(ce, want.closureSet), want.hubs())
							got := ft.admitsBeside(ce, extra)
							require.Equal(t, admitted, got, fmt.Sprintf("limit=%d bound=%q required=%v held=%v candidate=%d extra=%v", limit, bound, required, h, ci, extra))
							require.Equal(t, before, ft.fanout, "admitsBeside changed the guard's counts")
							seen[got]++
							if got && bound != "" && want.fanout["sha256:"+scopeShared] > limit && ci == 1 {
								exempted++
							}
						}
					}
				}
			}
		}
	}
	require.NotZero(t, seen[true], "no case was admitted")
	require.NotZero(t, seen[false], "no case was refused")
	require.NotZero(t, exempted, "the bound-commit exemption was never what admitted a candidate")
}
