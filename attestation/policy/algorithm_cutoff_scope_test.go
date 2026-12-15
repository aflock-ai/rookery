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
	"fmt"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/algpolicy"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
	"github.com/aflock-ai/rookery/attestation/intoto"
	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

const (
	scopeCommit      = "3333333333333333333333333333333333333333"
	scopeOtherCommit = "2222222222222222222222222222222222222222"
	scopeArtifact    = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	scopeShared      = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	scopeOutside     = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

// scopeCVR is a collection named name, carrying a git attestation for commit
// and a subject per digest, signed by vs, read from its own stored bytes.
func scopeCVR(ref, name, commit string, digests []string, vs ...cryptoutil.Verifier) source.CollectionVerificationResult {
	body, _ := json.Marshal(map[string]any{"commithash": commit})
	c := source.CollectionVerificationResult{Verifiers: vs}
	c.Reference = ref
	c.Collection = attestation.Collection{Name: name, Attestations: []attestation.CollectionAttestation{{
		Type: gitAttestationType, Attestation: attestation.NewRawAttestation(gitAttestationType, body),
	}}}
	subjects := make([]intoto.Subject, 0, len(digests))
	for i, d := range digests {
		subjects = append(subjects, intoto.Subject{Name: fmt.Sprintf("artifact-%d", i), Digest: map[string]string{"sha256": d}})
	}
	c.Statement = intoto.Statement{Type: intoto.StatementType, Subject: subjects, PredicateType: attestation.CollectionType}
	s := evidenceseal.StoredOf([]byte(ref))
	c.Stored = &s
	return c
}

// scopeStream is stepAwareVerifiedSource with SearchStream, so a verify over
// it takes the streamed path.
type scopeStream struct{ *stepAwareVerifiedSource }

func (s scopeStream) SearchStream(ctx context.Context, step string, digests, atts []string, yield func(source.CollectionVerificationResult) error) error {
	cvrs, _ := s.Search(ctx, step, digests, atts)
	for _, c := range cvrs {
		if err := yield(c); err != nil {
			return err
		}
	}
	return nil
}

// An unread countersign record stops the verify only on a collection the
// out-of-scope filters would keep. Each case is run over the batch and the
// streamed path. The live signer L passes the evaluated commit's evidence;
// R is retired and every record read fails (503), so with its record read R
// might count. The attacker's side: a collection the commit binding, the
// step name or the subject fan-out guard would exclude even with R admitted
// is not evidence for this verify, so its unread record cannot change the
// verdict; one they would keep, or one whose admission would change what
// the fan-out guard admits, ends the verify with no verdict.
func TestAlgorithmCutoffUnreadRecordOutsideTheVerifyScope(t *testing.T) { //nolint:funlen
	f := newCutoffFixture(t)
	L, R := f.live, f.retired
	live := scopeCVR("live", "build", scopeCommit, []string{scopeArtifact, scopeShared}, L)
	for _, tc := range []struct {
		name        string
		bound       bool // WithCommitBinding(scopeCommit)
		fanout      int  // WithMaxSubjectFanout
		collections []source.CollectionVerificationResult
		// noRecord names collections whose read is served with no record,
		// so R is denied there; every other read fails.
		noRecord  []string
		noVerdict bool
		denied    bool // the verify reaches a denial: nothing else passes
	}{
		// The commit binding.
		{name: "another commit's retired collection", bound: true,
			collections: []source.CollectionVerificationResult{live, scopeCVR("old", "build", scopeOtherCommit, []string{scopeArtifact}, R)}},
		{name: "another commit's collection signed live and retired", bound: true,
			collections: []source.CollectionVerificationResult{live, scopeCVR("old", "build", scopeOtherCommit, []string{scopeArtifact}, L, R)}},
		{name: "a retired collection with an empty commithash", bound: true,
			collections: []source.CollectionVerificationResult{live, scopeCVR("old", "build", "", []string{scopeArtifact}, R)}},
		{name: "the evaluated commit's retired collection", bound: true, noVerdict: true,
			collections: []source.CollectionVerificationResult{live, scopeCVR("same", "build", scopeCommit, []string{scopeArtifact}, R)}},
		{name: "the evaluated commit's collection signed live and retired", bound: true, noVerdict: true,
			collections: []source.CollectionVerificationResult{live, scopeCVR("same", "build", scopeCommit, []string{scopeArtifact}, L, R)}},
		// The step name: the gate skips a collection named for another step.
		{name: "a retired collection named for another step",
			collections: []source.CollectionVerificationResult{live, scopeCVR("other", "test", scopeCommit, []string{scopeArtifact}, R)}},
		// The subject fan-out guard.
		{name: "two hub-excluded retired siblings", fanout: 1,
			collections: []source.CollectionVerificationResult{live,
				scopeCVR("sib1", "build", scopeCommit, []string{scopeShared}, R), scopeCVR("sib2", "build", scopeCommit, []string{scopeShared}, R)}},
		// Hub-excluded only when both count: a record read as carrying no
		// signer would leave the other sibling within the limit.
		{name: "two retired siblings each within the limit alone", fanout: 2, noVerdict: true,
			collections: []source.CollectionVerificationResult{live,
				scopeCVR("sib1", "build", scopeCommit, []string{scopeShared}, R), scopeCVR("sib2", "build", scopeCommit, []string{scopeShared}, R)}},
		{name: "a retired collection outside the closure", fanout: 2,
			collections: []source.CollectionVerificationResult{live, scopeCVR("far", "build", scopeCommit, []string{scopeOutside}, R)}},
		{name: "a retired collection outside the closure, alone", fanout: 2, denied: true,
			collections: []source.CollectionVerificationResult{scopeCVR("far", "build", scopeCommit, []string{scopeOutside}, R)}},
		// Each record may or may not carry its signer: a sibling read as
		// carrying none leaves the other within the limit.
		{name: "two retired siblings, one served with no record", fanout: 2, noRecord: []string{"sib1"}, noVerdict: true,
			collections: []source.CollectionVerificationResult{live,
				scopeCVR("sib1", "build", scopeCommit, []string{scopeShared}, R), scopeCVR("sib2", "build", scopeCommit, []string{scopeShared}, R)}},
		{name: "one retired sibling the guard would admit", fanout: 2, noVerdict: true,
			collections: []source.CollectionVerificationResult{live, scopeCVR("sib1", "build", scopeCommit, []string{scopeShared}, R)}},
		{name: "retired siblings whose admission would demote the live evidence", fanout: 2, noVerdict: true,
			collections: []source.CollectionVerificationResult{scopeCVR("live", "build", scopeCommit, []string{scopeShared}, L),
				scopeCVR("sib1", "build", scopeCommit, []string{scopeShared}, R), scopeCVR("sib2", "build", scopeCommit, []string{scopeShared}, R)}},
		// Both filters at once: hub-excluded siblings of another commit.
		{name: "hub-excluded retired siblings of another commit", bound: true, fanout: 2,
			collections: []source.CollectionVerificationResult{live,
				scopeCVR("sib1", "build", scopeOtherCommit, []string{scopeShared}, R), scopeCVR("sib2", "build", scopeOtherCommit, []string{scopeShared}, R)}},
	} {
		for _, streamed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/streamed=%v", tc.name, streamed), func(t *testing.T) {
				// A fresh slice per run: the batch path writes each triaged
				// collection back into the slice its source returned.
				cs := append([]source.CollectionVerificationResult(nil), tc.collections...)
				batch := &stepAwareVerifiedSource{byStep: map[string][]source.CollectionVerificationResult{"build": cs}}
				var src source.VerifiedSourcer = batch
				if streamed {
					src = scopeStream{batch}
				}
				reads := 0
				opts := []VerifyOption{WithVerifiedSource(src),
					WithSubjectDigests([]string{"sha256:" + scopeArtifact, "sha256:" + scopeShared}),
					WithAlgorithmCutoff(AlgorithmCutoff{
						Policy: algpolicy.Policy{RetireAfter: map[string]time.Time{"ecdsa-p256-sha256": f.cutoff}},
						Pins:   []string{f.pin},
						Records: func(_ context.Context, gitoid string) ([]evidenceseal.Countersignature, error) {
							reads++
							for _, ref := range tc.noRecord {
								if evidenceseal.StoredOf([]byte(ref)).Gitoid.String() == gitoid {
									return nil, nil
								}
							}
							return nil, errors.New("archivista countersignatures: 503")
						},
						Now: func() time.Time { return f.cutoff.Add(time.Hour) },
					})}
				if tc.bound {
					opts = append(opts, WithCommitBinding(scopeCommit))
				}
				if tc.fanout > 0 {
					opts = append(opts, WithMaxSubjectFanout(tc.fanout))
				}
				p := Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, Steps: map[string]Step{"build": {
					Name: "build", Attestations: []Attestation{{Type: gitAttestationType}},
					Functionaries: []Functionary{{Type: "publickey", PublicKeyID: f.liveID}, {Type: "publickey", PublicKeyID: f.retiredID}},
				}}}
				pass, _, err := p.Verify(context.Background(), opts...)
				require.NotZero(t, reads, "the retired signer's records were never read")
				if tc.denied {
					require.False(t, pass)
					require.False(t, NoVerdict(err), "%v", err)
					require.NotErrorIs(t, err, ErrCountersignUnread)
					return
				}
				if tc.noVerdict {
					require.False(t, pass)
					require.True(t, NoVerdict(err), "%v", err)
					require.ErrorIs(t, err, ErrCountersignUnread)
					return
				}
				require.NoError(t, err)
				require.True(t, pass)
			})
		}
	}
}
