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
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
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

// cutoffFixture is a P-256 signer (the retired algorithm), a P-384 signer
// (live), the stored bytes a collection was read from, and two countersign
// keys: cs is pinned, other is not.
type cutoffFixture struct {
	retired, live cryptoutil.Verifier
	retiredID     string
	liveID        string
	stored        []byte
	cs, other     evidenceseal.Signer
	pin           string
	cutoff        time.Time
}

func newCutoffFixture(t *testing.T) cutoffFixture {
	t.Helper()
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	f := cutoffFixture{
		retired: cryptoutil.NewECDSAVerifier(&p256.PublicKey, crypto.SHA256),
		live:    cryptoutil.NewECDSAVerifier(&p384.PublicKey, crypto.SHA384),
		stored:  []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}`),
		cutoff:  time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	f.retiredID, err = f.retired.KeyID()
	require.NoError(t, err)
	f.liveID, err = f.live.KeyID()
	require.NoError(t, err)
	dir := t.TempDir()
	newSigner := func(name string) (evidenceseal.Signer, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(key)
		require.NoError(t, err)
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
		s, err := evidenceseal.NewFileSigner(p)
		require.NoError(t, err)
		spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		require.NoError(t, err)
		return s, spki
	}
	var spki []byte
	f.cs, spki = newSigner("cs.pem")
	f.pin = evidenceseal.KeySHA256(spki)
	f.other, _ = newSigner("other.pem")
	return f
}

// record is a countersign record by s over envelope, stating createdAt.
func (f cutoffFixture) record(t *testing.T, s evidenceseal.Signer, envelope []byte, createdAt time.Time) evidenceseal.Countersignature {
	t.Helper()
	rec, err := evidenceseal.Countersign(context.Background(), s, envelope, createdAt, f.cutoff.Add(time.Hour))
	require.NoError(t, err)
	return rec
}

// forged is a record by the pinned key that names the stored bytes' gitoid
// but another SHA-384: a store that rewrote the bytes under the same name.
func (f cutoffFixture) forged(t *testing.T, createdAt time.Time) evidenceseal.Countersignature {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(f.cs.Public())
	require.NoError(t, err)
	st := evidenceseal.Statement{Gitoid: evidenceseal.GitoidOf(f.stored), SHA384: sha512.Sum384([]byte("other bytes")),
		CreatedAt: createdAt, SignedAt: f.cutoff.Truncate(time.Second), KeySHA256: evidenceseal.KeySHA256(spki)}
	msg := st.Marshal()
	sig, err := f.cs.Sign(context.Background(), msg)
	require.NoError(t, err)
	return evidenceseal.Countersignature{Statement: string(msg), Signature: sig, PublicKey: spki}
}

func (f cutoffFixture) collection(stored []byte, vs ...cryptoutil.Verifier) source.CollectionVerificationResult {
	c := source.CollectionVerificationResult{Verifiers: vs}
	c.Statement.PredicateType = attestation.CollectionType
	if stored != nil {
		s := evidenceseal.StoredOf(stored)
		c.Stored = &s
	}
	return c
}

// cutoffCVR is a collection for step signed by v, with one attestation.
func cutoffCVR(step string, v cryptoutil.Verifier, att attestation.CollectionAttestation) source.CollectionVerificationResult {
	c := source.CollectionVerificationResult{Verifiers: []cryptoutil.Verifier{v}}
	c.Collection = attestation.Collection{Name: step, Attestations: []attestation.CollectionAttestation{att}}
	c.Statement = intoto.Statement{PredicateType: attestation.CollectionType}
	return c
}

func (f cutoffFixture) newCutoff(now time.Time, pins []string, records CountersignRecords) *algorithmCutoff {
	vo := &verifyOptions{}
	WithAlgorithmCutoff(AlgorithmCutoff{
		Policy:  algpolicy.Policy{RetireAfter: map[string]time.Time{"ecdsa-p256-sha256": f.cutoff}},
		Pins:    pins,
		Records: records,
		Now:     func() time.Time { return now },
	})(vo)
	return vo.cutoff
}

// TestAlgorithmCutoffDecidesAtTriage walks the cutoff from the attacker's
// side: a P-256 signer decided just before, exactly at and after the cutoff,
// records that do not carry it (made at the cutoff, over other bytes, naming
// the right gitoid with another digest, by an unpinned key, unparseable), and
// records that could not be read. A refusal on records that were read is a
// denial; one that rests on a read that failed is no verdict, never "before
// the cutoff".
func TestAlgorithmCutoffDecidesAtTriage(t *testing.T) { //nolint:funlen
	f := newCutoffFixture(t)
	before := f.cutoff.Add(-time.Second)
	errDown := errors.New("archivista countersignatures: 503")
	served := func(recs ...evidenceseal.Countersignature) CountersignRecords {
		return func(context.Context, string) ([]evidenceseal.Countersignature, error) {
			return append([]evidenceseal.Countersignature{}, recs...), nil
		}
	}
	failing := func(err error) CountersignRecords {
		return func(context.Context, string) ([]evidenceseal.Countersignature, error) { return nil, err }
	}
	garbage := evidenceseal.Countersignature{Statement: "not a statement", Signature: []byte("x"), PublicKey: []byte("y")}
	pins := []string{f.pin}

	for _, tc := range []struct {
		name    string
		now     time.Time
		pins    []string
		records CountersignRecords
		stored  []byte
		want    string // "pass", "deny" or "no-verdict"
		reads   bool   // the records must have been read
	}{
		{name: "just before the cutoff, no record needed", now: f.cutoff.Add(-time.Nanosecond), pins: pins, records: failing(errDown), want: "pass"},
		{name: "exactly at the cutoff, no record", now: f.cutoff, pins: pins, records: served(), want: "deny", reads: true},
		{name: "exactly at the cutoff, a record from before it", now: f.cutoff, pins: pins, records: served(f.record(t, f.cs, f.stored, before)), want: "pass", reads: true},
		{name: "after the cutoff, a record from before it", now: f.cutoff.Add(time.Hour), pins: pins, records: served(f.record(t, f.cs, f.stored, before)), want: "pass", reads: true},
		{name: "after the cutoff, a record made exactly at it", now: f.cutoff.Add(time.Hour), pins: pins, records: served(f.record(t, f.cs, f.stored, f.cutoff)), want: "deny", reads: true},
		{name: "after the cutoff, a record made after it", now: f.cutoff.Add(time.Hour), pins: pins, records: served(f.record(t, f.cs, f.stored, f.cutoff.Add(time.Minute))), want: "deny", reads: true},
		{name: "a record over other bytes", now: f.cutoff.Add(time.Hour), pins: pins, records: served(f.record(t, f.cs, []byte("other bytes"), before)), want: "deny", reads: true},
		{name: "a record naming the gitoid with another digest", now: f.cutoff.Add(time.Hour), pins: pins, records: served(f.forged(t, before)), want: "deny", reads: true},
		{name: "a record by an unpinned key", now: f.cutoff.Add(time.Hour), pins: pins, records: served(f.record(t, f.other, f.stored, before)), want: "deny", reads: true},
		{name: "an unparseable record", now: f.cutoff.Add(time.Hour), pins: pins, records: served(garbage), want: "deny", reads: true},
		{name: "a covering record among bad ones", now: f.cutoff.Add(time.Hour), pins: pins, records: served(garbage, f.record(t, f.other, f.stored, before), f.record(t, f.cs, f.stored, before)), want: "pass", reads: true},
		{name: "no pins: nothing can carry it, nothing is read", now: f.cutoff.Add(time.Hour), records: failing(errDown), want: "deny"},
		{name: "the read failed (403, 503, an unparseable delivery)", now: f.cutoff.Add(time.Hour), pins: pins, records: failing(errDown), want: "no-verdict", reads: true},
		{name: "no store to read", now: f.cutoff.Add(time.Hour), pins: pins, want: "no-verdict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int64
			records := tc.records
			if records != nil {
				inner := records
				records = func(ctx context.Context, gitoid string) ([]evidenceseal.Countersignature, error) {
					calls.Add(1)
					require.Equal(t, evidenceseal.GitoidOf(f.stored).String(), gitoid)
					return inner(ctx, gitoid)
				}
			}
			step := Step{Name: "build", Functionaries: []Functionary{{Type: "publickey", PublicKeyID: f.retiredID}}}
			cutoff := f.newCutoff(tc.now, tc.pins, records)
			_, rejected := step.triageOne(context.Background(), cutoff, f.collection(f.stored, f.retired), nil)
			if tc.reads {
				require.Equal(t, int64(1), calls.Load())
			} else {
				require.Zero(t, calls.Load())
			}
			if tc.want == "pass" {
				require.Nil(t, rejected)
				return
			}
			require.NotNil(t, rejected)
			require.ErrorIs(t, rejected.Reason, ErrAlgorithmRefused)
			unread := cutoff.unreadRefusal()
			require.Equal(t, tc.want == "no-verdict", unread != nil, "%v", unread)
			if unread != nil {
				require.True(t, NoVerdict(unread), "%v", unread)
				require.ErrorIs(t, unread, ErrAlgorithmRefused)
			}
		})
	}

	t.Run("a source that kept no digest of the stored bytes is no verdict", func(t *testing.T) {
		step := Step{Name: "build", Functionaries: []Functionary{{Type: "publickey", PublicKeyID: f.retiredID}}}
		cutoff := f.newCutoff(f.cutoff.Add(time.Hour), pins, served(f.record(t, f.cs, f.stored, before)))
		_, rejected := step.triageOne(context.Background(), cutoff, f.collection(nil, f.retired), nil)
		require.NotNil(t, rejected)
		require.True(t, NoVerdict(cutoff.unreadRefusal()), "%v", cutoff.unreadRefusal())
	})
}

// A refused signer leaves the collection's signers before the threshold
// counts them, so a two-signer rule is not met by one live signer and one
// retired one; and a live signer beside a refused one still passes a
// one-signer step.
func TestAlgorithmCutoffRefusedSignerCountsNowhere(t *testing.T) {
	f := newCutoffFixture(t)
	now := f.cutoff.Add(time.Hour)
	none := func(context.Context, string) ([]evidenceseal.Countersignature, error) {
		return []evidenceseal.Countersignature{}, nil
	}
	functionaries := []Functionary{{Type: "publickey", PublicKeyID: f.retiredID}, {Type: "publickey", PublicKeyID: f.liveID}}

	two := Step{Name: "build", Functionaries: functionaries, Threshold: 2}
	_, rejected := two.triageOne(context.Background(), nil, f.collection(f.stored, f.retired, f.live), nil)
	require.Nil(t, rejected, "without a cutoff both signers count")
	_, rejected = two.triageOne(context.Background(), f.newCutoff(now, []string{f.pin}, none), f.collection(f.stored, f.retired, f.live), nil)
	require.NotNil(t, rejected)
	require.ErrorIs(t, rejected.Reason, ErrAlgorithmRefused)
	var threshold ErrFunctionaryThresholdNotMet
	require.ErrorAs(t, rejected.Reason, &threshold)
	require.False(t, NoVerdict(rejected.Reason))

	one := Step{Name: "build", Functionaries: functionaries}
	kept, rejected := one.triageOne(context.Background(), f.newCutoff(now, []string{f.pin}, none), f.collection(f.stored, f.retired, f.live), nil)
	require.Nil(t, rejected)
	require.Len(t, kept.ValidFunctionaries, 1)
	require.Len(t, kept.Verifiers, 1)
	kid, err := kept.Verifiers[0].KeyID()
	require.NoError(t, err)
	require.Equal(t, f.liveID, kid)
}

// TestAlgorithmCutoffInsideVerify runs the cutoff through Policy.Verify. A
// refused collection fails its step before any other step reads it: deploy's
// Rego, which denies whenever build's evidence is in its input, passes, so
// the refused collection never reached a cross-step read. No record is a
// denial (no error); a failed read is no verdict (an error NoVerdict reads);
// a covering record passes. Each collection's records are read once.
func TestAlgorithmCutoffInsideVerify(t *testing.T) { //nolint:funlen
	f := newCutoffFixture(t)
	now := f.cutoff.Add(time.Hour)
	buildType, deployType := "https://example.com/build/v1", "https://example.com/deploy/v1"
	deny := []byte("package sawbuild\n\ndeny[msg] {\n\tinput.steps.build[_]\n\tmsg := \"deploy read build's evidence\"\n}\n")
	steps := map[string]Step{
		"build": {Name: "build", Functionaries: []Functionary{{Type: "publickey", PublicKeyID: f.retiredID}},
			Attestations: []Attestation{{Type: buildType}}},
		"deploy": {Name: "deploy", AttestationsFrom: []string{"build"}, Functionaries: []Functionary{{Type: "publickey", PublicKeyID: f.liveID}},
			Attestations: []Attestation{{Type: deployType, RegoPolicies: []RegoPolicy{{Module: deny, Name: "sawbuild.rego"}}}}},
	}
	newSource := func() *stepAwareVerifiedSource {
		build := cutoffCVR("build", f.retired, attestation.CollectionAttestation{Type: buildType, Attestation: &marshalableAttestor{AttName: "build", AttType: buildType}})
		s := evidenceseal.StoredOf(f.stored)
		build.Stored = &s
		deploy := cutoffCVR("deploy", f.live, attestation.CollectionAttestation{Type: deployType, Attestation: &marshalableAttestor{AttName: "deploy", AttType: deployType}})
		return &stepAwareVerifiedSource{byStep: map[string][]source.CollectionVerificationResult{"build": {build}, "deploy": {deploy}}}
	}

	for _, tc := range []struct {
		name string
		recs []evidenceseal.Countersignature
		err  error
		want string
	}{
		{name: "covered", recs: []evidenceseal.Countersignature{f.record(t, f.cs, f.stored, f.cutoff.Add(-time.Second))}, want: "pass"},
		{name: "no record", recs: []evidenceseal.Countersignature{}, want: "deny"},
		{name: "read failed", err: errors.New("archivista countersignatures: 403"), want: "no-verdict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int64
			records := func(context.Context, string) ([]evidenceseal.Countersignature, error) {
				calls.Add(1)
				return tc.recs, tc.err
			}
			p := Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, Steps: steps}
			opts := append([]VerifyOption{WithVerifiedSource(newSource()), WithSubjectDigests([]string{"sha256:abc"})}, WithAlgorithmCutoff(AlgorithmCutoff{
				Policy: algpolicy.Policy{RetireAfter: map[string]time.Time{"ecdsa-p256-sha256": f.cutoff}},
				Pins:   []string{f.pin}, Records: records, Now: func() time.Time { return now },
			}))
			pass, results, err := p.Verify(context.Background(), opts...)
			require.Equal(t, int64(1), calls.Load(), "the records are read once per envelope")
			switch tc.want {
			case "pass":
				require.NoError(t, err)
				require.False(t, pass, "deploy's Rego denies once build's evidence is in its input")
				require.True(t, results["build"].HasPassed())
			case "deny":
				require.NoError(t, err)
				require.False(t, pass)
				require.False(t, results["build"].HasPassed())
				require.True(t, results["deploy"].HasPassed(), "deploy never read the refused collection")
				require.ErrorIs(t, results["build"].Rejected[0].Reason, ErrAlgorithmRefused)
			case "no-verdict":
				require.Error(t, err)
				require.True(t, NoVerdict(err), "%v", err)
				require.ErrorIs(t, err, ErrAlgorithmRefused)
			}
		})
	}
}
