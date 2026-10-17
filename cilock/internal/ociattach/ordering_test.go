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

package ociattach

import (
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle/bundletest"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/stretchr/testify/require"
)

// The tests here are #13535: --replace orders by the signed timeVerified, and
// the RFC 3161 token on the envelope is a third party's clock to check it by.

// signedAt is a VSA signed with timeVerified tv and timestamped by an
// authority whose clock reads genTime.
func signedAt(t *testing.T, tsa *bundletest.TSA, d name.Digest, result string, tv, genTime time.Time) dsse.Envelope {
	t.Helper()
	env, _ := bundletest.Signed(t, tsa.At(genTime), hexOf(d), bundletest.VSAType, map[string]any{
		"verificationResult": result,
		"timeVerified":       tv.Format(time.RFC3339Nano),
	})
	return env
}

// Every offset of timeVerified from genTime, on both sides of both bounds:
// only [genTime - 5m, genTime + 1s] may order a --replace. genTime is two
// hours back, so even the "ahead" rows pass the host clock check and only
// the token can refuse them.
func TestReplaceNeedsTimeVerifiedToAgreeWithTheTimestamp(t *testing.T) {
	tsa := bundletest.NewTSA(t)
	g := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	for _, c := range []struct {
		name string
		off  time.Duration
		ok   bool
	}{
		{"an hour behind", -time.Hour, false},
		{"just past the lag", -5*time.Minute - time.Second, false},
		{"at the lag", -5 * time.Minute, true},
		{"a minute behind", -time.Minute, true},
		{"equal", 0, true},
		{"at the slack", time.Second, true},
		{"just past the slack", time.Second + time.Millisecond, false},
		{"ten minutes ahead", 10 * time.Minute, false},
		{"an hour ahead", time.Hour, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := pushImage(t, true)
			_, err := Attach(d, signedAt(t, tsa, d, "PASSED", g.Add(c.off), g), true, Registry{})
			if c.ok {
				require.NoError(t, err)
				return
			}
			require.Error(t, err, "timeVerified %s from genTime must not order a --replace", c.off)
			require.ErrorContains(t, err, "clock")
			listed, lerr := referrers(d, Registry{})
			require.NoError(t, lerr)
			require.Empty(t, listed, "a refused --replace writes nothing")
		})
	}
}

// A PASSED made at -40m on a clock 20 minutes fast signs -20m. On main it
// outranked, and deleted, a FAILED made at -30m on a correct clock.
func TestAFastClockVerdictNeverRemovesATrulyNewerOne(t *testing.T) {
	tsa := bundletest.NewTSA(t)
	now := time.Now().Truncate(time.Second)
	for _, route := range []string{"referrers", "cosign .att"} {
		t.Run(route, func(t *testing.T) {
			d := pushImage(t, route == "referrers")
			failed := signedAt(t, tsa, d, "FAILED", now.Add(-30*time.Minute), now.Add(-30*time.Minute))
			fast := signedAt(t, tsa, d, "PASSED", now.Add(-20*time.Minute), now.Add(-40*time.Minute))
			attach := func(env dsse.Envelope) error {
				if route == "referrers" {
					_, err := Attach(d, env, true, Registry{})
					return err
				}
				_, err := AttachCosignAtt(d, indented(t, env), true, Registry{})
				return err
			}
			require.NoError(t, attach(failed))
			err := attach(fast)
			require.ErrorContains(t, err, "clock ran ahead")
			var got []dsse.Envelope
			if route == "referrers" {
				got, err = Fetch(d, bundletest.VSAType, Registry{})
			} else {
				got, err = FetchCosignAtt(d, bundletest.VSAType, Registry{})
			}
			require.NoError(t, err)
			require.Equal(t, []dsse.Envelope{failed}, got, "the FAILED stays, and the fast PASSED is not written")
		})
	}
}

// A FAILED made at -10m on a clock 40 minutes slow signs -50m. On main an
// honest PASSED from -30m deleted it. It must stay until a verdict the
// authority stamped after it supersedes it.
func TestABackdatedVerdictStaysUntilOneTimestampedAfterIt(t *testing.T) {
	tsa := bundletest.NewTSA(t)
	now := time.Now().Truncate(time.Second)
	d := pushImage(t, true)
	back := signedAt(t, tsa, d, "FAILED", now.Add(-50*time.Minute), now.Add(-10*time.Minute))
	_, err := Attach(d, back, false, Registry{})
	require.NoError(t, err)

	older := signedAt(t, tsa, d, "PASSED", now.Add(-30*time.Minute), now.Add(-30*time.Minute))
	h, err := Attach(d, older, true, Registry{})
	var pe *PruneError
	require.ErrorAs(t, err, &pe, "the backdated FAILED cannot be ordered by its signed time, so it is reported")
	require.Equal(t, h, pe.Attached)
	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.ElementsMatch(t, []dsse.Envelope{back, older}, got, "the FAILED stays; Kyverno denies on it")

	newer := signedAt(t, tsa, d, "PASSED", now.Add(-5*time.Minute), now.Add(-5*time.Minute))
	_, err = Attach(d, newer, true, Registry{})
	require.NoError(t, err)
	got, err = Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.Equal(t, []dsse.Envelope{newer}, got, "a verdict the authority stamped after it supersedes it")
}

// A token counts only for the signature it timestamps: one moved from
// another envelope, one that is not a token, and one of an unknown type all
// leave the VSA unorderable. The .att route writes the envelope as it is, so
// all three reach the ordering check there; the referrers route converts it
// to a Sigstore bundle first, which may refuse a malformed token earlier.
// Either way nothing is written.
func TestATimestampMustBeForItsOwnSignature(t *testing.T) {
	tsa := bundletest.NewTSA(t)
	now := time.Now().Truncate(time.Second)
	for name, tamper := range map[string]func(*dsse.Signature, dsse.Envelope){
		"another signature's token": func(s *dsse.Signature, donor dsse.Envelope) { s.Timestamps = donor.Signatures[0].Timestamps },
		"not a token":               func(s *dsse.Signature, _ dsse.Envelope) { s.Timestamps[0].Data = []byte("not a token") },
		"unknown type":              func(s *dsse.Signature, _ dsse.Envelope) { s.Timestamps[0].Type = "roughtime" },
	} {
		for _, route := range []string{"referrers", "cosign .att"} {
			t.Run(name+"/"+route, func(t *testing.T) {
				d := pushImage(t, route == "referrers")
				donor := signedAt(t, tsa, d, "PASSED", now.Add(-time.Minute), now.Add(-time.Minute))
				env := signedAt(t, tsa, d, "PASSED", now.Add(-2*time.Minute), now.Add(-2*time.Minute))
				env.Signatures[0].Timestamps = append([]dsse.SignatureTimestamp(nil), env.Signatures[0].Timestamps...)
				tamper(&env.Signatures[0], donor)
				if route == "cosign .att" {
					_, err := AttachCosignAtt(d, indented(t, env), true, Registry{})
					require.ErrorContains(t, err, "cannot order it")
					return
				}
				_, err := Attach(d, env, true, Registry{})
				require.Error(t, err)
				if name == "another signature's token" {
					require.ErrorContains(t, err, "cannot order it")
				}
				listed, lerr := referrers(d, Registry{})
				require.NoError(t, lerr)
				require.Empty(t, listed, "nothing is written")
			})
		}
	}
}

// Without a token, nothing changes: the signed time alone orders it.
func TestAVSAWithoutATimestampStillOrdersBySignedTime(t *testing.T) {
	tsa := bundletest.NewTSA(t)
	d := pushImage(t, true)
	older, newer := vsa(t, tsa, d, "PASSED"), vsa(t, tsa, d, "FAILED")
	older.Signatures[0].Timestamps, newer.Signatures[0].Timestamps = nil, nil
	_, err := Attach(d, older, true, Registry{})
	require.NoError(t, err)
	_, err = Attach(d, newer, true, Registry{})
	require.NoError(t, err)
	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.Equal(t, []dsse.Envelope{newer}, got)
}
