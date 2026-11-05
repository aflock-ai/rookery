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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle/bundletest"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/require"
)

// pushImage starts an in-process registry and pushes one random image. With
// referrers false the registry has no referrers API, so ggcr keeps the
// distribution spec's sha256-<hex> fallback tag index instead.
func pushImage(t *testing.T, referrers bool) name.Digest {
	t.Helper()
	srv := httptest.NewServer(registry.New(registry.WithReferrersSupport(referrers), registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "http://") + "/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img))
	h, err := img.Digest()
	require.NoError(t, err)
	return tag.Context().Digest(h.String())
}

func hexOf(d name.Digest) string { return strings.TrimPrefix(d.DigestStr(), "sha256:") }

// vsaClock gives each vsa() call a later timeVerified than the one before, an
// hour back from now at the start, so --replace has a signed order to read.
// The authority's clock agrees with the signer's.
var vsaClock atomic.Int64

func vsa(t *testing.T, tsa *bundletest.TSA, d name.Digest, result string) dsse.Envelope {
	t.Helper()
	tv := time.Now().Add(-time.Hour + time.Duration(vsaClock.Add(1))*time.Second)
	env, _ := bundletest.Signed(t, tsa.At(tv), hexOf(d), bundletest.VSAType, map[string]any{
		"verificationResult": result,
		"timeVerified":       tv.Format(time.RFC3339Nano),
	})
	return env
}

func TestAttachThenFetchKeepsTheTimestamp(t *testing.T) {
	{
		const referrers = true
		d := pushImage(t, referrers)
		tsa := bundletest.NewTSA(t)
		env, key := bundletest.Signed(t, tsa, hexOf(d), bundletest.VSAType, map[string]any{
			"verificationResult": "PASSED", "timeVerified": time.Now().Format(time.RFC3339Nano),
		})

		_, err := Attach(d, env, false, Registry{})
		require.NoError(t, err, "referrers API: %v", referrers)
		got, err := Fetch(d, bundletest.VSAType, Registry{})
		require.NoError(t, err)
		require.Equal(t, []dsse.Envelope{env}, got, "the envelope comes back with its timestamp (referrers API: %v)", referrers)
		require.NoError(t, (&policy.TimestampConstraint{MaxAge: "1h"}).Check(bundletest.VerifiedTimes(t, got[0], key, tsa), time.Now()))

		again, err := Attach(d, env, true, Registry{})
		require.NoError(t, err)
		got, err = Fetch(d, "", Registry{})
		require.NoError(t, err)
		require.Len(t, got, 1, "re-attaching the same envelope leaves one referrer (digest %s): the manifest is deterministic", again)
	}
}

// Kyverno denies an image when any attached summary fails its conditions,
// so a re-verify must replace the old summary, and only that one.
func TestReplaceRemovesOnlyTheSamePredicateType(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	other, _ := bundletest.Signed(t, tsa, hexOf(d), "https://example.com/other/v1", map[string]any{})
	_, err := Attach(d, vsa(t, tsa, d, "PASSED"), false, Registry{})
	require.NoError(t, err)
	_, err = Attach(d, other, false, Registry{})
	require.NoError(t, err)

	failed := vsa(t, tsa, d, "FAILED")
	_, err = Attach(d, failed, true, Registry{})
	require.NoError(t, err)

	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.Equal(t, []dsse.Envelope{failed}, got)
	got, err = Fetch(d, "https://example.com/other/v1", Registry{})
	require.NoError(t, err)
	require.Equal(t, []dsse.Envelope{other}, got)
}

// Without the referrers API the listing is a tag index ggcr appends to and a
// manifest delete does not edit, so neither --replace nor the cap-race
// rollback could take an entry out again. Attach refuses that registry before
// it writes anything; fetch still reads what another tool put there.
func TestAttachRefusesARegistryWithoutTheReferrersAPI(t *testing.T) {
	d := pushImage(t, false)
	tsa := bundletest.NewTSA(t)
	passed := vsa(t, tsa, d, "PASSED")
	b, err := ocibundle.FromEnvelope(passed)
	require.NoError(t, err)
	pushReferrer(t, d, ocibundle.MediaType, ocibundle.MediaType, b) // lands in the fallback tag index

	for _, replace := range []bool{false, true} {
		_, err = Attach(d, vsa(t, tsa, d, "FAILED"), replace, Registry{})
		require.ErrorContains(t, err, "referrers API", "replace: %v", replace)
	}
	got, err := Fetch(d, "", Registry{})
	require.NoError(t, err, "a refused attach leaves the image readable")
	require.Equal(t, []dsse.Envelope{passed}, got, "and writes nothing")
}

// A registry with a private CA is reached through Registry.Transport on every
// request, the referrers listing included.
func TestTheCallersTransportReachesTheReferrersListing(t *testing.T) {
	srv := httptest.NewTLSServer(registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	reg := Registry{Transport: srv.Client().Transport}
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "https://") + "/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img, remote.WithTransport(reg.Transport)))
	h, err := img.Digest()
	require.NoError(t, err)
	d := tag.Context().Digest(h.String())

	tsa := bundletest.NewTSA(t)
	env := vsa(t, tsa, d, "PASSED")
	_, err = Attach(d, env, true, reg)
	require.NoError(t, err)
	got, err := Fetch(d, "", reg)
	require.NoError(t, err)
	require.Equal(t, []dsse.Envelope{env}, got)

	_, err = Fetch(d, "", Registry{})
	require.Error(t, err, "without the CA the default transport cannot reach it, so the test does exercise the custom one")
}

// A delete the registry still lists after the read-backs is reported, never
// taken as a replace the registry made. The new referrer stays attached.
func TestReplaceReportsWhenTheDeleteStaysListed(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	old, err := Attach(d, vsa(t, tsa, d, "PASSED"), false, Registry{})
	require.NoError(t, err)
	// A lagging index: after the delete it still serves the old referrer
	// next to the new one.
	settle := settledReferrers
	t.Cleanup(func() { settledReferrers = settle })
	settledReferrers = func(d name.Digest, _ func([]v1.Descriptor) bool, reg Registry) ([]v1.Descriptor, error) {
		l, err := referrers(d, reg)
		if err == nil && !containsDigest(l, old) {
			l = append(l, v1.Descriptor{Digest: old})
		}
		return l, err
	}
	h, err := Attach(d, vsa(t, tsa, d, "FAILED"), true, Registry{})
	var pe *PruneError
	require.ErrorAs(t, err, &pe)
	require.ErrorContains(t, err, "still listed")
	require.ErrorContains(t, err, old.String())
	require.Equal(t, h, pe.Attached)
}

// Two replaces of the same predicate type race. B writes after A listed the
// image, so B's referrer is not A's to delete: were it, A and B could each
// delete the other's and both report success with nothing left.
func TestReplaceKeepsAReferrerWrittenAfterItsListing(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	passed := vsa(t, tsa, d, "PASSED")
	_, err := Attach(d, passed, false, Registry{})
	require.NoError(t, err)
	a, b := vsa(t, tsa, d, "FAILED"), vsa(t, tsa, d, "FAILED")

	settle := settledReferrers
	t.Cleanup(func() { settledReferrers = settle })
	settledReferrers = func(d name.Digest, done func([]v1.Descriptor) bool, reg Registry) ([]v1.Descriptor, error) {
		settledReferrers = settle
		_, err := Attach(d, b, false, Registry{}) // B's write lands between A's listing and A's replace
		require.NoError(t, err)
		return settle(d, done, reg)
	}
	_, err = Attach(d, a, true, Registry{})
	require.NoError(t, err)

	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.ElementsMatch(t, []dsse.Envelope{a, b}, got, "A removed what it listed (PASSED), not B's")
}

// B replaces while A is between its write and its read-back. B's verdict is
// newer by signed time, so B removes A's referrer: A must not report success
// for a referrer that is gone, and B's survives.
func TestConcurrentReplacesLeaveTheNewestAndFailTheOther(t *testing.T) {
	n, i := settleAttempts, settleInterval
	settleAttempts, settleInterval = 3, time.Millisecond
	t.Cleanup(func() { settleAttempts, settleInterval = n, i })
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	_, err := Attach(d, vsa(t, tsa, d, "PASSED"), false, Registry{})
	require.NoError(t, err)
	a, b := vsa(t, tsa, d, "FAILED"), vsa(t, tsa, d, "FAILED") // b is signed later

	settle := settledReferrers
	t.Cleanup(func() { settledReferrers = settle })
	var errB error
	settledReferrers = func(d name.Digest, done func([]v1.Descriptor) bool, reg Registry) ([]v1.Descriptor, error) {
		settledReferrers = settle // B runs with the real read-back
		_, errB = Attach(d, b, true, Registry{})
		return settle(d, done, reg)
	}
	_, errA := Attach(d, a, true, Registry{})
	require.NoError(t, errB)
	require.ErrorIs(t, errA, ErrNotConfirmed, "A's referrer is gone, so A cannot report success")

	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.Equal(t, []dsse.Envelope{b}, got)
}

// The mirror image, and the fail-open of #13077: the replace that runs LATER
// carries the OLDER verdict. It must not remove the newer one.
// signer is one VSA signer, its timestamp authority, and the ReplaceTrust
// that vouches for both.
type signer struct {
	key *ecdsa.PrivateKey
	tsa *bundletest.TSA
}

func newSigner(t *testing.T) signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return signer{key: key, tsa: bundletest.NewTSA(t)}
}

// vsa is a VSA by s, timestamped at its timeVerified, later than every vsa
// made before it.
func (s signer) vsa(t *testing.T, d name.Digest, result string) dsse.Envelope {
	t.Helper()
	tv := time.Now().Add(-time.Hour + time.Duration(vsaClock.Add(1))*time.Second)
	return bundletest.SignedBy(t, s.key, s.tsa.At(tv), hexOf(d), bundletest.VSAType, map[string]any{
		"verificationResult": result, "timeVerified": tv.Format(time.RFC3339Nano),
	})
}

func (s signer) trust(t *testing.T) ReplaceTrust {
	t.Helper()
	v, err := cryptoutil.NewVerifier(&s.key.PublicKey)
	require.NoError(t, err)
	return ReplaceTrust{
		Keys:       []cryptoutil.Verifier{v},
		Timestamps: []timestamp.TimestampVerifier{timestamp.NewVerifier(timestamp.VerifyWithCerts([]*x509.Certificate{s.tsa.Root}))},
	}
}

func TestAnOlderVerdictNeverRemovesANewerOne(t *testing.T) {
	d := pushImage(t, true)
	s := newSigner(t)
	reg := Registry{Trust: s.trust(t)}
	older, newer := s.vsa(t, d, "PASSED"), s.vsa(t, d, "FAILED")
	_, err := Attach(d, newer, true, reg)
	require.NoError(t, err)
	_, err = Attach(d, older, true, reg)
	require.ErrorIs(t, err, ErrStaleVerdict, "a --replace older than a trusted attached verdict is not written")

	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.Equal(t, []dsse.Envelope{newer}, got, "the FAILED stays, and no older PASSED sits beside it")

	// Without --replace an attach only adds; the FAILED still stays.
	_, err = Attach(d, older, false, reg)
	require.NoError(t, err)
	got, err = Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.ElementsMatch(t, []dsse.Envelope{older, newer}, got, "the FAILED stays; Kyverno denies on it")
}

// Anyone who can write referrers can attach a VSA dated later than the real
// one. Without trust in its signer and timestamp authority it has no say in
// the order, so it cannot make a legitimate --replace stale (8c rule 6).
func TestAForgedLaterVerdictDoesNotMakeAReplaceStale(t *testing.T) {
	d := pushImage(t, true)
	legit, forger := newSigner(t), newSigner(t)
	reg := Registry{Trust: legit.trust(t)}
	mine := legit.vsa(t, d, "FAILED")
	forged := forger.vsa(t, d, "PASSED") // signed and timestamped later, by an untrusted key and authority
	_, err := Attach(d, forged, false, Registry{})
	require.NoError(t, err)

	_, err = Attach(d, mine, true, reg)
	require.NoError(t, err, "the forged later PASSED does not make the real FAILED stale")
	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.Contains(t, got, mine, "the FAILED is attached, so Kyverno denies")

	_, err = Attach(d, legit.vsa(t, d, "PASSED"), true, Registry{})
	require.NoError(t, err, "with no trust at all, nothing is newer either")
}

// A referrer --replace cannot read may be a newer FAILED, so a verdict that
// may admit is not written beside it. A FAILED is written anyway: refusing it
// could leave an older PASSED as the image's only verdict.
func TestAnUnreadableReferrerRefusesOnlyAVerdictThatMayAdmit(t *testing.T) {
	d := pushImage(t, true)
	s := newSigner(t)
	held := s.vsa(t, d, "FAILED")
	_, err := Attach(d, held, false, Registry{})
	require.NoError(t, err)
	b, err := ocibundle.FromEnvelope(held)
	require.NoError(t, err)
	rt := blobGone{base: remote.DefaultTransport, suffix: "/blobs/" + blob(b, ocibundle.MediaType).digest.String()}
	reg := Registry{Transport: rt, Trust: s.trust(t)}

	passed := s.vsa(t, d, "PASSED")
	_, err = Attach(d, passed, true, reg)
	require.ErrorIs(t, err, ErrUnreadNewer)
	l, _, err := listReferrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, l, 1, "nothing was written")

	_, err = Attach(d, s.vsa(t, d, "FAILED"), true, reg)
	var pe *PruneError
	require.ErrorAs(t, err, &pe, "the FAILED is written; only the unreadable one is left")
	l, _, err = listReferrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, l, 2)
}

// --replace orders by a signed time, so a statement without one is refused
// before anything is written.
func TestReplaceNeedsASignedTime(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	noTime, _ := bundletest.Signed(t, tsa, hexOf(d), bundletest.VSAType, map[string]any{"verificationResult": "PASSED"})
	other, _ := bundletest.Signed(t, tsa, hexOf(d), "https://example.com/other/v1", map[string]any{"timeVerified": time.Now().Format(time.RFC3339)})
	future, _ := bundletest.Signed(t, tsa, hexOf(d), bundletest.VSAType, map[string]any{"timeVerified": time.Now().Add(time.Hour).Format(time.RFC3339)})
	for name, env := range map[string]dsse.Envelope{"no timeVerified": noTime, "not a VSA": other, "clock ahead": future} {
		_, err := Attach(d, env, true, Registry{})
		require.ErrorContains(t, err, "--replace", name)
	}
	listed, err := referrers(d, Registry{})
	require.NoError(t, err)
	require.Empty(t, listed, "nothing was written")
}

// Two attaches both list 255 referrers before either writes, so both pass the
// cap check and the subject reaches 257. Nothing is taken back: Kyverno reads
// at most 50 referrers and denies above that, so the subject is closed, never
// open. Fetch refuses the list, and a --replace shrinks it again.
func TestAttachLeavesItsWriteWhenARaceCrossesTheCap(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	old := vsa(t, tsa, d, "PASSED")
	_, err := Attach(d, old, false, Registry{})
	require.NoError(t, err)
	for i := 0; i < maxReferrers-2; i++ {
		pushReferrer(t, d, "application/spdx+json", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3","n":`+strconv.Itoa(i)+`}`))
	}
	settle := settledReferrers
	t.Cleanup(func() { settledReferrers = settle })
	settledReferrers = func(d name.Digest, done func([]v1.Descriptor) bool, reg Registry) ([]v1.Descriptor, error) {
		settledReferrers = settle
		// The other attach's write, made after it too listed 255.
		pushReferrer(t, d, "application/spdx+json", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3","n":"other"}`))
		return settle(d, done, reg)
	}
	_, err = Attach(d, vsa(t, tsa, d, "FAILED"), false, Registry{})
	require.NoError(t, err, "its own referrer is listed; being over the cap is not its failure")

	_, err = referrers(d, Registry{})
	require.ErrorIs(t, err, errOverCap, "fetch refuses a list over the cap")

	_, err = Attach(d, vsa(t, tsa, d, "PASSED"), true, Registry{})
	require.NoError(t, err, "a replace is admitted over the cap and removes the superseded VSAs")
	listed, err := referrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, listed, maxReferrers, "257 + 1 new - 2 superseded")
}

// Attach refuses a bundle fetch would refuse to read, before it writes.
func TestAttachRefusesABundleOverTheFetchCap(t *testing.T) {
	n := maxBundleBytes
	maxBundleBytes = 512
	t.Cleanup(func() { maxBundleBytes = n })
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	_, err := Attach(d, vsa(t, tsa, d, "PASSED"), false, Registry{})
	require.ErrorContains(t, err, "over the cap")
	listed, err := referrers(d, Registry{})
	require.NoError(t, err)
	require.Empty(t, listed, "nothing was written")
}

// pagingRegistry serves ggcr's registry, but answers a referrers list of more
// than one entry with the first entry and a Link to a next page, as the
// distribution spec lets a registry do.
func pagingRegistry(t *testing.T) name.Digest {
	t.Helper()
	return pagingRegistryWithLink(t, `rel="next"`)
}

func pagingRegistryWithLink(t *testing.T, rel string) name.Digest {
	t.Helper()
	inner := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.Contains(r.URL.Path, "/referrers/") {
			inner.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		inner.ServeHTTP(rec, r)
		var im v1.IndexManifest
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &im) != nil || len(im.Manifests) < 2 {
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		im.Manifests = im.Manifests[:1]
		b, _ := json.Marshal(im)
		w.Header().Set("Content-Type", string(types.OCIImageIndex))
		w.Header().Set("Link", `<`+r.URL.Path+`?last=1>; `+rel)
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "http://") + "/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img))
	h, err := img.Digest()
	require.NoError(t, err)
	return tag.Context().Digest(h.String())
}

// A matching bundle on the second page must not vanish from a successful
// fetch, escape a replace, or dodge the cap: a paged listing is refused.
func TestAPagedReferrersListIsRefused(t *testing.T) {
	d := pagingRegistry(t)
	tsa := bundletest.NewTSA(t)
	pushReferrer(t, d, "application/spdx+json", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3"}`))
	b, err := ocibundle.FromEnvelope(vsa(t, tsa, d, "PASSED"))
	require.NoError(t, err)
	pushReferrer(t, d, ocibundle.MediaType, ocibundle.MediaType, b)

	_, err = Fetch(d, bundletest.VSAType, Registry{})
	require.ErrorContains(t, err, "pages the referrers list")
	_, err = Attach(d, vsa(t, tsa, d, "FAILED"), true, Registry{})
	require.ErrorContains(t, err, "pages the referrers list")
}

// Attach checks the referrer cap before it writes: a 257th referrer would
// make the listing unreadable to fetch and to --replace.
func TestAttachRefusesAtTheReferrerCap(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	first := vsa(t, tsa, d, "PASSED")
	_, err := Attach(d, first, false, Registry{})
	require.NoError(t, err)
	for i := 1; i < maxReferrers; i++ {
		pushReferrer(t, d, "application/spdx+json", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3","n":`+strconv.Itoa(i)+`}`))
	}
	listed, err := referrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, listed, maxReferrers)

	_, err = Attach(d, vsa(t, tsa, d, "FAILED"), false, Registry{})
	require.ErrorContains(t, err, "cap")
	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err, "the image stays readable at the cap")
	require.Equal(t, []dsse.Envelope{first}, got)

	// A replace is admitted at the cap: it removes the superseded VSA as it adds.
	failed := vsa(t, tsa, d, "FAILED")
	_, err = Attach(d, failed, true, Registry{})
	require.NoError(t, err)
	got, err = Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.Equal(t, []dsse.Envelope{failed}, got)
}

func TestAttachRefusesAnEnvelopeAboutAnotherImage(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	env, _ := bundletest.Signed(t, tsa, strings.Repeat("ab", 32), bundletest.VSAType, map[string]any{})
	_, err := Attach(d, env, false, Registry{})
	require.ErrorContains(t, err, "does not name "+d.DigestStr())

	unsigned := vsa(t, tsa, d, "PASSED")
	unsigned.Signatures = nil
	_, err = Attach(d, unsigned, false, Registry{})
	require.ErrorContains(t, err, "no signatures")

	// The envelope names the missing digest, so only the existence check can
	// refuse it.
	missing := d.Context().Digest("sha256:" + strings.Repeat("cd", 32))
	_, err = Attach(missing, vsa(t, tsa, missing, "PASSED"), false, Registry{})
	require.ErrorContains(t, err, "image "+missing.String())
}

func TestParseDigestRefRefusesATag(t *testing.T) {
	_, err := ParseDigestRef("registry.example.com/app:1")
	require.ErrorContains(t, err, "not pinned by digest")
	d, err := ParseDigestRef("registry.example.com/app:1@sha256:" + strings.Repeat("ab", 32))
	require.NoError(t, err)
	require.Equal(t, "registry.example.com/app@sha256:"+strings.Repeat("ab", 32), d.String(), "the tag is dropped, never resolved")
}

// pushReferrer writes a referrer of d by hand, bypassing Attach's checks.
func pushReferrer(t *testing.T, d name.Digest, artifactType string, layerType types.MediaType, content []byte) {
	t.Helper()
	subject, err := remote.Head(d)
	require.NoError(t, err)
	layer, cfg := blob(content, layerType), blob(emptyConfig, emptyConfigType)
	for _, x := range []blobInfo{cfg, layer} {
		require.NoError(t, remote.WriteLayer(d.Context(), static.NewLayer(x.b, x.mt)))
	}
	m, err := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": types.OCIManifestSchema1, "artifactType": artifactType,
		"config":  v1.Descriptor{MediaType: emptyConfigType, Digest: cfg.digest, Size: cfg.size},
		"layers":  []v1.Descriptor{{MediaType: layerType, Digest: layer.digest, Size: layer.size}},
		"subject": v1.Descriptor{MediaType: subject.MediaType, Digest: subject.Digest, Size: subject.Size},
	})
	require.NoError(t, err)
	h, _, err := v1.SHA256(bytes.NewReader(m))
	require.NoError(t, err)
	require.NoError(t, remote.Put(d.Context().Digest(h.String()), rawManifest{m}))
}

// The manifest subject and the listing are unsigned hints: a referrer that
// names this image but carries a statement about another one is refused.
func TestFetchRefusesAReferrerWhoseStatementNamesAnotherImage(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	env, _ := bundletest.Signed(t, tsa, strings.Repeat("ab", 32), bundletest.VSAType, map[string]any{})
	b, err := ocibundle.FromEnvelope(env)
	require.NoError(t, err)
	pushReferrer(t, d, ocibundle.MediaType, ocibundle.MediaType, b)

	_, err = Fetch(d, "", Registry{})
	require.ErrorContains(t, err, "does not name "+d.DigestStr())
}

// Other tools' referrers (a signature, an SBOM) are not ours: skipped, and
// they do not stop a fetch or a replace.
func TestOtherReferrersAreSkipped(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	pushReferrer(t, d, "application/spdx+json", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3"}`))
	_, err := Attach(d, vsa(t, tsa, d, "PASSED"), false, Registry{})
	require.NoError(t, err)
	failed := vsa(t, tsa, d, "FAILED")
	_, err = Attach(d, failed, true, Registry{})
	require.NoError(t, err)
	got, err := Fetch(d, "", Registry{})
	require.NoError(t, err)
	require.Equal(t, []dsse.Envelope{failed}, got)
}

// The referrers API is recognised by its exact path. A repository named
// referrers/... on a registry without the API answers its fallback tag at
// /v2/referrers/.../manifests/sha256-..., which must not pass for the API.
func TestARepositoryNamedReferrersIsNotTakenForTheAPI(t *testing.T) {
	srv := httptest.NewServer(registry.New(registry.WithReferrersSupport(false), registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "http://") + "/referrers/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img))
	h, err := img.Digest()
	require.NoError(t, err)
	d := tag.Context().Digest(h.String())
	tsa := bundletest.NewTSA(t)
	pushReferrer(t, d, "application/spdx+json", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3"}`)) // creates the fallback tag

	_, err = Attach(d, vsa(t, tsa, d, "PASSED"), true, Registry{})
	require.ErrorContains(t, err, "referrers API")
}

// A listing can start to page between admit and the read-back. The attach
// that tipped it reports the read-back failure as not confirmed; its write
// stays, and so does everything else.
func TestAttachReportsWhenTheListingStartsToPage(t *testing.T) {
	d := pagingRegistry(t)
	tsa := bundletest.NewTSA(t)
	pushReferrer(t, d, "application/spdx+json", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3"}`))

	_, err := Attach(d, vsa(t, tsa, d, "PASSED"), false, Registry{})
	require.ErrorIs(t, err, ErrNotConfirmed)
	require.ErrorContains(t, err, "pages the referrers list")
}

// Adobe's Artifactory failure mode can acknowledge the write and return a
// successful referrers response while omitting the newly written VSA. The
// manifest is directly readable in this fixture, but Kyverno discovers VSAs
// through the referrers index, so attach must not report success.
func TestAttachDoesNotTreatAnOmittedReferrerAsConfirmed(t *testing.T) {
	inner := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	var writtenPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/manifests/") {
			writtenPath = r.URL.Path
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/referrers/") {
			w.Header().Set("Content-Type", string(types.OCIImageIndex))
			_, _ = w.Write([]byte(`{"schemaVersion":2,"mediaType":"` + string(types.OCIImageIndex) + `","manifests":[]}`))
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	img, err := random.Image(256, 1)
	require.NoError(t, err)
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "http://") + "/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img))
	h, err := img.Digest()
	require.NoError(t, err)
	d := tag.Context().Digest(h.String())

	oldAttempts, oldInterval := settleAttempts, settleInterval
	settleAttempts, settleInterval = 1, 0
	t.Cleanup(func() { settleAttempts, settleInterval = oldAttempts, oldInterval })

	tsa := bundletest.NewTSA(t)
	_, err = Attach(d, vsa(t, tsa, d, "PASSED"), false, Registry{})
	require.ErrorIs(t, err, ErrNotConfirmed)
	require.NotEmpty(t, writtenPath, "the fixture must accept the manifest write")
	resp, err := http.Get(srv.URL + writtenPath)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "the written manifest exists even though discovery omitted it")
}

// The same envelope attached twice is one referrer: the manifest is
// deterministic, so the second PUT lands on the digest already there, and a
// read-back that fails the second time takes nothing from the first.
func TestReattachingTheSameEnvelopeIsOneReferrer(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	env := vsa(t, tsa, d, "PASSED")
	a, err := Attach(d, env, false, Registry{})
	require.NoError(t, err)
	b, err := Attach(d, env, false, Registry{})
	require.NoError(t, err)
	require.Equal(t, a, b)

	settle := settledReferrers
	t.Cleanup(func() { settledReferrers = settle })
	settledReferrers = func(name.Digest, func([]v1.Descriptor) bool, Registry) ([]v1.Descriptor, error) {
		settledReferrers = settle
		return nil, errors.New("read-back failed")
	}
	_, err = Attach(d, env, false, Registry{})
	require.ErrorIs(t, err, ErrNotConfirmed)

	listed, err := referrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, listed, 1)
	require.Equal(t, a, listed[0].Digest)
}

// Every legal spelling of the next-page relation is caught: spaces around
// the equals sign, a relation list, other casing.
func TestEverySpellingOfANextPageIsRefused(t *testing.T) {
	for _, rel := range []string{`rel = "next"`, `rel="alternate next"`, `REL=NEXT`, `rel="next"; title="more"`} {
		d := pagingRegistryWithLink(t, rel)
		tsa := bundletest.NewTSA(t)
		pushReferrer(t, d, "application/spdx+json", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3"}`))
		b, err := ocibundle.FromEnvelope(vsa(t, tsa, d, "PASSED"))
		require.NoError(t, err)
		pushReferrer(t, d, ocibundle.MediaType, ocibundle.MediaType, b)
		_, err = Fetch(d, "", Registry{})
		require.ErrorContains(t, err, "pages the referrers list", "Link rel %q", rel)
	}
}

// A manifest PUT that commits and then answers 500 (or times out) failed for
// the caller but landed in the registry. Attach reports it as not confirmed
// and leaves it: a stray FAILED only makes the image harder to admit.
func TestAttachLeavesAPutThatLandedButFailed(t *testing.T) {
	inner := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	var failNext atomic.Bool // every manifest PUT stores, then answers 504, retries included
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/manifests/sha256:") && failNext.Load() {
			inner.ServeHTTP(httptest.NewRecorder(), r) // stored
			http.Error(w, "gateway timeout", http.StatusGatewayTimeout)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "http://") + "/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img))
	h, err := img.Digest()
	require.NoError(t, err)
	d := tag.Context().Digest(h.String())

	failNext.Store(true)
	tsa := bundletest.NewTSA(t)
	_, err = Attach(d, vsa(t, tsa, d, "FAILED"), false, Registry{})
	require.ErrorIs(t, err, ErrNotConfirmed)
	listed, err := referrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, listed, 1, "the landed write is left: deleting a verdict because a PUT errored can only help admission")
}

// A candidate --replace cannot read is left where it is: the new referrer is
// attached, the unreadable one is reported, and nothing is deleted on a guess.
func TestReplaceLeavesAnUnreadableCandidate(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	passed := vsa(t, tsa, d, "PASSED")
	_, err := Attach(d, passed, false, Registry{})
	require.NoError(t, err)
	pushReferrer(t, d, ocibundle.MediaType, ocibundle.MediaType, []byte(`{"not":"a bundle"}`))

	failed := vsa(t, tsa, d, "FAILED")
	h, err := Attach(d, failed, true, Registry{})
	var pe *PruneError
	require.ErrorAs(t, err, &pe)
	require.Len(t, pe.Left, 1)
	require.Equal(t, h, pe.Attached)
	listed, err := referrers(d, Registry{})
	require.NoError(t, err)
	require.True(t, containsDigest(listed, h), "the new referrer is attached")
	require.Len(t, listed, 2, "the unreadable one stays; the readable, older PASSED goes")
	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.Error(t, err, "and fetch refuses the unreadable one, so Kyverno-side nothing is hidden by it")
	require.Nil(t, got)
}

// The caller's context is cancelled after the registry stored the manifest
// and before the PUT answered. The write landed; attach reports it unconfirmed
// and does not touch it.
func TestAttachLeavesAWriteAfterTheCallersContextIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	inner := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	var armed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if armed.Load() && r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/manifests/sha256:") {
			inner.ServeHTTP(httptest.NewRecorder(), r) // stored
			cancel()                                   // the caller gives up before the answer
			<-r.Context().Done()
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "http://") + "/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img))
	h, err := img.Digest()
	require.NoError(t, err)
	d := tag.Context().Digest(h.String())

	armed.Store(true)
	tsa := bundletest.NewTSA(t)
	_, err = Attach(d, vsa(t, tsa, d, "FAILED"), false, Registry{Options: []remote.Option{remote.WithContext(ctx)}})
	require.ErrorIs(t, err, ErrNotConfirmed)
	listed, err := referrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, listed, 1, "the landed write is left")
}

// From the #13077 round-11 review (att's TestTakeBackCatchesAPutThatCommitsAfterTheFirstDelete):
// a PUT that has not committed when the client gives up, and commits later.
// The old rollback deleted, saw a 404, and stopped, so the manifest landed
// after cleanup. Now nothing is deleted, so there is no cleanup to outrun: the
// FAILED lands next to the PASSED, Kyverno denies, and no DELETE was sent.
func TestAPutThatCommitsAfterAttachReturnedIsLeftAndHarmless(t *testing.T) {
	inner := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	var armed atomic.Bool
	var deletes atomic.Int32
	var pending atomic.Pointer[http.Request]
	var body atomic.Pointer[[]byte]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete:
			deletes.Add(1)
		case armed.Load() && r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/manifests/sha256:"):
			b, _ := io.ReadAll(r.Body)
			body.Store(&b)
			pending.Store(r.Clone(context.Background()))
			http.Error(w, "gateway timeout", http.StatusGatewayTimeout) // not stored yet
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "http://") + "/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img))
	h, err := img.Digest()
	require.NoError(t, err)
	d := tag.Context().Digest(h.String())
	tsa := bundletest.NewTSA(t)
	passed, failed := vsa(t, tsa, d, "PASSED"), vsa(t, tsa, d, "FAILED")
	_, err = Attach(d, passed, false, Registry{})
	require.NoError(t, err)

	armed.Store(true)
	_, err = Attach(d, failed, true, Registry{})
	require.ErrorIs(t, err, ErrNotConfirmed)
	armed.Store(false)
	late := pending.Load()
	late.Body = io.NopCloser(bytes.NewReader(*body.Load()))
	inner.ServeHTTP(httptest.NewRecorder(), late) // the registry commits it now

	require.Zero(t, deletes.Load(), "attach never deleted anything on its own account")
	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.ElementsMatch(t, []dsse.Envelope{passed, failed}, got, "both are listed, so an all-must-pass policy denies")

	// The next re-verify, with a later signed time, repairs it.
	newest := vsa(t, tsa, d, "PASSED")
	_, err = Attach(d, newest, true, Registry{})
	require.NoError(t, err)
	got, err = Fetch(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.Equal(t, []dsse.Envelope{newest}, got)
}

// The exposure floor: a verdict that never reaches the registry cannot be
// seen by it. The PASSED stays admitted exactly as long as the policy's
// freshness window lets it, and no longer.
func TestAVerdictThatNeverLandsIsBoundedByFreshness(t *testing.T) {
	passed := seen{verdict: "PASSED", t: modelBase}
	require.True(t, kyvernoAdmits([]seen{passed}, modelBase.Add(freshness-time.Second)))
	require.False(t, kyvernoAdmits([]seen{passed}, modelBase.Add(freshness)), "stale at N")
	require.False(t, kyvernoAdmits([]seen{passed, {verdict: "FAILED", t: modelBase.Add(time.Minute)}}, modelBase.Add(2*time.Minute)), "all must pass")
	require.False(t, kyvernoAdmits(nil, modelBase), "nothing attached is denied")
}

// Referrers returns the unfiltered list and says which route it read.
func TestReferrersListsEverythingAndNamesTheRoute(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	pushReferrer(t, d, "application/spdx+json", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3"}`))
	h, err := Attach(d, vsa(t, tsa, d, "PASSED"), false, Registry{})
	require.NoError(t, err)

	listed, route, err := Referrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, listed, 2, "the SBOM counts too: Kyverno counts before it filters")
	require.Equal(t, RouteReferrersAPI, route)

	e, err := FetchOne(d, h, Registry{})
	require.NoError(t, err)
	require.NotEmpty(t, e.Signatures)
	for _, x := range listed {
		if x.Digest != h {
			_, err = FetchOne(d, x.Digest, Registry{})
			require.True(t, IsNotBundle(err))
		}
	}

	fb := pushImage(t, false)
	pushReferrer(t, fb, "application/spdx+json", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3"}`))
	_, route, err = Referrers(fb, Registry{})
	require.NoError(t, err)
	require.Equal(t, RouteFallbackIndex, route)
}

// A registry that answers the referrers path with 200 but another content
// type is not serving the API as far as ggcr and Kyverno are concerned: they
// read the fallback tag, so attach must not write through it as if it were.
func TestA200WithoutTheIndexContentTypeIsNotTheReferrersAPI(t *testing.T) {
	inner := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/referrers/") {
			rec := httptest.NewRecorder()
			inner.ServeHTTP(rec, r)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "http://") + "/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img))
	h, err := img.Digest()
	require.NoError(t, err)
	d := tag.Context().Digest(h.String())

	_, route, err := Referrers(d, Registry{})
	require.NoError(t, err)
	require.Equal(t, RouteFallbackIndex, route)
	tsa := bundletest.NewTSA(t)
	_, err = Attach(d, vsa(t, tsa, d, "PASSED"), false, Registry{})
	require.ErrorContains(t, err, "referrers API")
}

// Two replaces admitted just under the cap both write before either reads
// back, so the subject sits at 513. Neither read-back refuses the list for
// its length, both prune, and the list shrinks. Were the listing length-capped,
// both read-backs would fail before pruning and every retry would fail the
// same way, and only a hand delete could recover the subject.
func TestConcurrentReplacesPastTheCapBothRecover(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	_, err := Attach(d, vsa(t, tsa, d, "PASSED"), false, Registry{})
	require.NoError(t, err)
	for i := 1; i < 2*maxReferrers-1; i++ {
		pushReferrer(t, d, "application/spdx+json", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3","n":`+strconv.Itoa(i)+`}`))
	}
	l, _, err := listReferrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, l, 2*maxReferrers-1)

	a, b := vsa(t, tsa, d, "FAILED"), vsa(t, tsa, d, "FAILED") // b is signed later
	settle := settledReferrers
	t.Cleanup(func() { settledReferrers = settle })
	var errB error
	settledReferrers = func(d name.Digest, done func([]v1.Descriptor) bool, reg Registry) ([]v1.Descriptor, error) {
		settledReferrers = settle
		_, errB = Attach(d, b, true, Registry{}) // B's write and whole replace land inside A's read-back window
		return settle(d, done, reg)
	}
	_, errA := Attach(d, a, true, Registry{})
	require.NoError(t, errB, "B read a 513-entry list and pruned")
	require.ErrorIs(t, errA, ErrNotConfirmed, "B, newer, pruned A's referrer, so A is not confirmed")

	got, err := Fetch(d, bundletest.VSAType, Registry{})
	require.Error(t, err, "fetch still refuses more than the cap: the SBOMs keep the subject over it")
	require.Nil(t, got)
	l, _, err = listReferrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, l, 2*maxReferrers-1, "the two superseded VSAs are gone and B's stays")

	// The same envelope retried past the cap re-writes a listed digest and
	// is admitted, read back and pruned like any other replace.
	_, err = Attach(d, b, true, Registry{})
	require.NoError(t, err)
}

// A candidate whose manifest is still listed but whose bundle blob is gone is
// not "already removed": it stays, and Fetch keeps failing on it, so replace
// must report it rather than succeed.
func TestReplaceReportsACandidateWhoseBundleBlobIsMissing(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	passed := vsa(t, tsa, d, "PASSED")
	old, err := Attach(d, passed, false, Registry{})
	require.NoError(t, err)
	b, err := ocibundle.FromEnvelope(passed)
	require.NoError(t, err)
	rt := blobGone{base: remote.DefaultTransport, suffix: "/blobs/" + blob(b, ocibundle.MediaType).digest.String()}

	h, err := Attach(d, vsa(t, tsa, d, "FAILED"), true, Registry{Transport: rt})
	var pe *PruneError
	require.ErrorAs(t, err, &pe, "a missing bundle blob is a prune failure, not an absent manifest")
	require.Equal(t, h, pe.Attached)
	require.Equal(t, []v1.Hash{old}, pe.Left)
	l, _, err := listReferrers(d, Registry{})
	require.NoError(t, err)
	require.True(t, containsDigest(l, old), "the unreadable candidate is left, not deleted")
	_, err = Fetch(d, bundletest.VSAType, Registry{Transport: rt})
	require.Error(t, err, "and Fetch still fails on it, which is why replace may not report success")
}

// blobGone answers 404 to a GET of one blob and passes everything else on.
type blobGone struct {
	base   http.RoundTripper
	suffix string
}

func (b blobGone) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, b.suffix) {
		body := io.NopCloser(strings.NewReader(`{"errors":[{"code":"BLOB_UNKNOWN","message":"blob unknown"}]}`))
		return &http.Response{StatusCode: http.StatusNotFound, Status: "404 Not Found", Header: http.Header{}, Body: body, Request: req}, nil
	}
	return b.base.RoundTrip(req)
}

// At the cap, a retry of an envelope that is already listed is not a new
// referrer: the manifest is deterministic, so it re-writes the same digest.
// Refusing it would leave an attach whose PUT landed but whose read-back
// failed unconfirmable forever.
func TestARetryOfAListedEnvelopeIsAdmittedAtTheCap(t *testing.T) {
	d := pushImage(t, true)
	tsa := bundletest.NewTSA(t)
	for i := 1; i < maxReferrers; i++ {
		pushReferrer(t, d, "application/spdx+json", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3","n":`+strconv.Itoa(i)+`}`))
	}
	env := vsa(t, tsa, d, "PASSED")
	settle := settledReferrers
	t.Cleanup(func() { settledReferrers = settle })
	settledReferrers = func(name.Digest, func([]v1.Descriptor) bool, Registry) ([]v1.Descriptor, error) {
		settledReferrers = settle
		return nil, errors.New("read-back failed")
	}
	_, err := Attach(d, env, false, Registry{}) // the 256th lands, unconfirmed
	require.ErrorIs(t, err, ErrNotConfirmed)
	listed, err := referrers(d, Registry{})
	require.NoError(t, err)
	require.Len(t, listed, maxReferrers)

	h, err := Attach(d, env, false, Registry{})
	require.NoError(t, err, "the retry adds no entry, so the cap does not apply")
	require.True(t, containsDigest(listed, h))
	_, err = Attach(d, vsa(t, tsa, d, "FAILED"), false, Registry{})
	require.ErrorContains(t, err, "cap", "a different envelope is still refused")
}
