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
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/algpolicy"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/stretchr/testify/require"
)

const cutoffExternalType = "https://example.com/cutoff-external/v1"

// TestAlgorithmCutoffDecidesExternalSigners runs the cutoff over an external
// attestation's functionary-matched signer through Policy.VerifyWithExternals
// (#25825), from the attacker's side: a P-256 signer past its cutoff counts
// only on a pinned record made before the cutoff over the exact stored bytes.
// A record that was read and does not carry it is a denial; one that could
// not be read (403, 503, no store, a source that kept no digest) is no
// verdict, for a required external and an optional one alike.
func TestAlgorithmCutoffDecidesExternalSigners(t *testing.T) { //nolint:funlen
	f := newCutoffFixture(t)
	before := f.cutoff.Add(-time.Second)
	served := func(recs ...evidenceseal.Countersignature) CountersignRecords {
		return func(context.Context, string) ([]evidenceseal.Countersignature, error) {
			return append([]evidenceseal.Countersignature{}, recs...), nil
		}
	}
	failing := func(status string) CountersignRecords {
		return func(context.Context, string) ([]evidenceseal.Countersignature, error) {
			return nil, errors.New("archivista countersignatures: " + status)
		}
	}
	for _, tc := range []struct {
		name     string
		signer   cryptoutil.Verifier
		records  CountersignRecords
		noStored bool
		optional bool
		want     string // "pass", "deny" or "no-verdict"
		reads    int64
	}{
		{name: "a covering record", signer: f.retired, records: served(f.record(t, f.cs, f.stored, before)), want: "pass", reads: 1},
		{name: "no record", signer: f.retired, records: served(), want: "deny", reads: 1},
		{name: "a record over other bytes", signer: f.retired, records: served(f.record(t, f.cs, []byte("other bytes"), before)), want: "deny", reads: 1},
		{name: "a record naming the gitoid with another digest", signer: f.retired, records: served(f.forged(t, before)), want: "deny", reads: 1},
		{name: "a record by an unpinned key", signer: f.retired, records: served(f.record(t, f.other, f.stored, before)), want: "deny", reads: 1},
		{name: "a record made at the cutoff", signer: f.retired, records: served(f.record(t, f.cs, f.stored, f.cutoff)), want: "deny", reads: 1},
		{name: "the delivery answered 403", signer: f.retired, records: failing("403"), want: "no-verdict", reads: 1},
		{name: "the delivery answered 503", signer: f.retired, records: failing("503"), want: "no-verdict", reads: 1},
		{name: "an optional external whose delivery answered 503", signer: f.retired, records: failing("503"), optional: true, want: "no-verdict", reads: 1},
		{name: "no store to read", signer: f.retired, want: "no-verdict"},
		{name: "a source that kept no digest of the stored bytes", signer: f.retired, records: served(f.record(t, f.cs, f.stored, before)), noStored: true, want: "no-verdict"},
		{name: "a live signer reads nothing", signer: f.live, records: failing("503"), want: "pass"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kid, err := tc.signer.KeyID()
			require.NoError(t, err)
			env := mkExternalEnvelope(t, cutoffExternalType, []byte(`{}`), tc.signer)
			if !tc.noStored {
				s := evidenceseal.StoredOf(f.stored)
				env.Stored = &s
			}
			p := Policy{Expires: futureExpiry(), Steps: map[string]Step{}, ExternalAttestations: map[string]ExternalAttestation{
				"ext": {Name: "ext", PredicateType: cutoffExternalType, Required: !tc.optional,
					Functionaries: []Functionary{{Type: "publickey", PublicKeyID: kid}}, RegoPolicies: []RegoPolicy{{Module: regoAccept, Name: "accept.rego"}}},
			}}
			var calls atomic.Int64
			var records CountersignRecords
			if tc.records != nil {
				records = func(ctx context.Context, gitoid string) ([]evidenceseal.Countersignature, error) {
					calls.Add(1)
					require.Equal(t, evidenceseal.GitoidOf(f.stored).String(), gitoid)
					return tc.records(ctx, gitoid)
				}
			}
			src := &stepAwareVerifiedSource{byPredicate: map[string][]source.StatementEnvelope{cutoffExternalType: {env}}}
			pass, _, ext, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(src), WithSubjectDigests([]string{"sha256:artifact"}),
				WithAlgorithmCutoff(AlgorithmCutoff{
					Policy: algpolicy.Policy{RetireAfter: map[string]time.Time{"ecdsa-p256-sha256": f.cutoff}},
					Pins:   []string{f.pin}, Records: records, Now: func() time.Time { return f.cutoff.Add(time.Hour) },
				}))
			require.Equal(t, tc.reads, calls.Load(), "records are read once, and only past a cutoff")
			switch tc.want {
			case "pass":
				require.NoError(t, err)
				require.True(t, pass)
				require.Len(t, ext["ext"].Passed, 1)
			case "deny":
				require.Error(t, err)
				require.False(t, pass)
				require.False(t, NoVerdict(err), "a record that was read and does not carry the signer is a denial: %v", err)
				require.ErrorIs(t, err, ErrAlgorithmRefused)
				require.Empty(t, ext["ext"].Passed)
			case "no-verdict":
				require.Error(t, err)
				require.False(t, pass)
				require.True(t, NoVerdict(err), "%v", err)
				require.ErrorIs(t, err, ErrCountersignUnread)
			}
		})
	}
}

// A refused signer beside a live one: the live signer still meets the
// external, and the refused one is not among its signers.
func TestAlgorithmCutoffExternalKeepsTheLiveSigner(t *testing.T) {
	f := newCutoffFixture(t)
	env := mkExternalEnvelope(t, cutoffExternalType, []byte(`{}`), f.retired, f.live)
	s := evidenceseal.StoredOf(f.stored)
	env.Stored = &s
	p := Policy{Expires: futureExpiry(), Steps: map[string]Step{}, ExternalAttestations: map[string]ExternalAttestation{
		"ext": {Name: "ext", PredicateType: cutoffExternalType, Required: true, RegoPolicies: []RegoPolicy{{Module: regoAccept, Name: "accept.rego"}},
			Functionaries: []Functionary{{Type: "publickey", PublicKeyID: f.retiredID}, {Type: "publickey", PublicKeyID: f.liveID}}},
	}}
	src := &stepAwareVerifiedSource{byPredicate: map[string][]source.StatementEnvelope{cutoffExternalType: {env}}}
	pass, _, ext, err := p.VerifyWithExternals(context.Background(), WithVerifiedSource(src), WithSubjectDigests([]string{"sha256:artifact"}),
		WithAlgorithmCutoff(AlgorithmCutoff{
			Policy: algpolicy.Policy{RetireAfter: map[string]time.Time{"ecdsa-p256-sha256": f.cutoff}},
			Pins:   []string{f.pin}, Now: func() time.Time { return f.cutoff.Add(time.Hour) },
			Records: func(context.Context, string) ([]evidenceseal.Countersignature, error) {
				return []evidenceseal.Countersignature{}, nil
			},
		}))
	require.NoError(t, err)
	require.True(t, pass)
	require.Len(t, ext["ext"].Passed, 1)
	signers := ext["ext"].Passed[0].Signers
	require.Len(t, signers, 1)
	kid, err := signers[0].KeyID()
	require.NoError(t, err)
	require.Equal(t, f.liveID, kid)
}

// The related statements' signers are decided for every copy of a payload,
// so which copy the source listed first never decides whether an unread
// record ends the verify (#25825).
func TestAlgorithmCutoffDecidesEveryRelatedCopy(t *testing.T) {
	f := newCutoffFixture(t)
	pred := []byte(`{"timeVerified":"2026-12-01T00:00:00Z"}`)
	copyBy := func(v cryptoutil.Verifier) source.StatementEnvelope {
		env := mkExternalEnvelope(t, cutoffExternalType, pred, v)
		s := evidenceseal.StoredOf([]byte(env.Reference + "-" + func() string { kid, _ := v.KeyID(); return kid }()))
		env.Stored = &s
		return env
	}
	live, retired := copyBy(f.live), copyBy(f.retired)
	ext := ExternalAttestation{PredicateType: cutoffExternalType, Related: &Related{},
		Functionaries: []Functionary{{Type: "publickey", PublicKeyID: f.liveID}, {Type: "publickey", PublicKeyID: f.retiredID}}}
	for name, pool := range map[string][]source.StatementEnvelope{"live first": {live, retired}, "retired first": {retired, live}} {
		t.Run(name, func(t *testing.T) {
			cutoff := f.newCutoff(f.cutoff.Add(time.Hour), []string{f.pin}, func(context.Context, string) ([]evidenceseal.Countersignature, error) {
				return nil, errors.New("archivista countersignatures: 403")
			})
			entries, err := relatedSelection(context.Background(), cutoff, pool, ext, "pkg:example/artifact", "sha256:artifact", nil, "")
			require.NoError(t, err)
			require.Len(t, entries, 1, "the live copy counts once")
			require.True(t, NoVerdict(cutoff.unreadRefusal()), "%v", cutoff.unreadRefusal())
		})
	}
}

// A related statement counts only through a signer the cutoff admits, as the
// candidate's own does (#25825).
func TestAlgorithmCutoffDecidesRelatedSigners(t *testing.T) {
	f := newCutoffFixture(t)
	env := mkExternalEnvelope(t, cutoffExternalType, []byte(`{}`), f.retired)
	s := evidenceseal.StoredOf(f.stored)
	env.Stored = &s
	functionaries := []Functionary{{Type: "publickey", PublicKeyID: f.retiredID}}
	none := func(context.Context, string) ([]evidenceseal.Countersignature, error) {
		return []evidenceseal.Countersignature{}, nil
	}
	covered := func(context.Context, string) ([]evidenceseal.Countersignature, error) {
		return []evidenceseal.Countersignature{f.record(t, f.cs, f.stored, f.cutoff.Add(-time.Second))}, nil
	}
	now := f.cutoff.Add(time.Hour)
	require.True(t, signedByFunctionary(context.Background(), nil, env, cutoffExternalType, functionaries, nil))
	require.False(t, signedByFunctionary(context.Background(), f.newCutoff(now, []string{f.pin}, none), env, cutoffExternalType, functionaries, nil))
	require.True(t, signedByFunctionary(context.Background(), f.newCutoff(now, []string{f.pin}, covered), env, cutoffExternalType, functionaries, nil))
}
