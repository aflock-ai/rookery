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

package jfrogevd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/ociattach"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle/bundletest"
	"github.com/stretchr/testify/require"
)

// forged is a VSA about x's image signed by a key JFrog does not trust, as
// anyone with Annotate on the repository can deploy one: JFrog stores it
// unverified.
func (x fixture) forged(t *testing.T, result string, tv time.Time) dsse.Envelope {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return bundletest.SignedBy(t, k, x.tsa.At(tv), strings.TrimPrefix(x.d.DigestStr(), "sha256:"), bundletest.VSAType,
		map[string]any{"verificationResult": result, "timeVerified": tv.Format(time.RFC3339Nano)})
}

func (x fixture) left(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, r := range x.f.records[fmt.Sprintf(subject, x.f.hex)] {
		out[r.view["name"].(string)] = r.view["verified"].(bool)
	}
	return out
}

// JFrog stores what a key it does not trust signed, and marks it unverified.
// A --replace never lets such a record decide the fate of a verified one:
// an unverified replacement deletes no verified VSA, and an unverified
// record, however new its signed time, never holds a verified verdict back.
func TestAnUnverifiedRecordNeverOutranksAVerifiedOne(t *testing.T) {
	now := time.Now()

	t.Run("an unverified replacement deletes no verified VSA", func(t *testing.T) {
		x := setup(t)
		good := x.vsa(t, "FAILED", now.Add(-time.Hour))
		require.NoError(t, x.c.RegisterKey(context.Background(), good.Signatures[0].KeyID, pubPEM(t, x.key)))
		_, err := Attach(context.Background(), x.c, x.d, good, Options{})
		require.NoError(t, err)

		_, err = Attach(context.Background(), x.c, x.d, x.forged(t, "PASSED", now), Options{Bundle: true, Replace: true})
		require.Equal(t, true, x.left(t)["evd-1.json"], "the verified FAILED is still attached")
		require.ErrorContains(t, err, "not removed")
		require.ErrorContains(t, err, "verified")
	})

	t.Run("an unverified newer record holds back no verified verdict", func(t *testing.T) {
		x := setup(t)
		good := x.vsa(t, "FAILED", now)
		require.NoError(t, x.c.RegisterKey(context.Background(), good.Signatures[0].KeyID, pubPEM(t, x.key)))
		// Dated ahead of the real verdict, inside the 5-minute skew --replace allows.
		_, err := Attach(context.Background(), x.c, x.d, x.forged(t, "PASSED", now.Add(3*time.Minute)), Options{Bundle: true})
		require.NoError(t, err)

		_, err = Attach(context.Background(), x.c, x.d, good, Options{Replace: true})
		require.NoError(t, err, "the forged record does not make the verified FAILED stale")
		require.Equal(t, map[string]bool{"evd-1.json": false, "evd-2.json": true}, x.left(t),
			"the FAILED lands verified; the newer unverified record is not ours to delete")
	})

	t.Run("unverified records still order among themselves", func(t *testing.T) {
		x := setup(t)
		older, newer := x.vsa(t, "PASSED", now.Add(-time.Hour)), x.vsa(t, "FAILED", now)
		_, err := Attach(context.Background(), x.c, x.d, older, Options{Bundle: true})
		require.NoError(t, err)
		_, err = Attach(context.Background(), x.c, x.d, newer, Options{Bundle: true, Replace: true})
		require.NoError(t, err)
		require.Equal(t, map[string]bool{"evd-2.json": false}, x.left(t), "bundle replaces bundle")
		_, err = Attach(context.Background(), x.c, x.d, older, Options{Bundle: true, Replace: true})
		require.ErrorIs(t, err, ociattach.ErrStaleVerdict)
	})
}
