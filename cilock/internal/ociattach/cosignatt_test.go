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
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle/bundletest"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/stretchr/testify/require"
)

// indented is env as a file a person might hand cilock: not the bytes
// json.Marshal would make, so a writer that re-marshals cannot pass.
func indented(t *testing.T, env dsse.Envelope) []byte {
	t.Helper()
	b, err := json.MarshalIndent(env, "", "   ")
	require.NoError(t, err)
	return append(b, '\n')
}

// cosignLayers reads d's .att tag the way cosign's Attestations() and so
// Kyverno type: Cosign do: the tagged image, each layer's bytes and its
// manifest annotations.
func cosignLayers(t *testing.T, d name.Digest) ([][]byte, []map[string]string) {
	t.Helper()
	img, err := remote.Image(attTag(d))
	require.NoError(t, err)
	m, err := img.Manifest()
	require.NoError(t, err)
	layers, err := img.Layers()
	require.NoError(t, err)
	out := make([][]byte, 0, len(layers))
	ann := make([]map[string]string, 0, len(layers))
	for i, l := range layers {
		rc, err := l.Uncompressed()
		require.NoError(t, err)
		b, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		out = append(out, b)
		ann = append(ann, m.Layers[i].Annotations)
	}
	return out, ann
}

func TestCosignAttWritesTheEnvelopeBytesUnchanged(t *testing.T) {
	d := pushImage(t, false)
	tsa := bundletest.NewTSA(t)
	env, key := bundletest.Signed(t, tsa, hexOf(d), bundletest.VSAType, map[string]any{
		"verificationResult": "PASSED", "timeVerified": time.Now().Format(time.RFC3339Nano),
	})
	raw := indented(t, env)

	_, err := AttachCosignAtt(d, raw, false, Registry{})
	require.NoError(t, err)

	layers, ann := cosignLayers(t, d)
	require.Equal(t, [][]byte{raw}, layers, "the layer is the file, byte for byte")
	require.Equal(t, map[string]string{cosignSigAnnotation: "", predicateAnnotation: bundletest.VSAType}, ann[0])

	got, err := FetchCosignAtt(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.Equal(t, []dsse.Envelope{env}, got)
	require.NoError(t, (&policy.TimestampConstraint{MaxAge: "1h"}).Check(bundletest.VerifiedTimes(t, got[0], key, tsa), time.Now()),
		"the RFC 3161 token cosign attach drops survives this route")
}

func TestCosignAttTwiceIsOneLayer(t *testing.T) {
	d := pushImage(t, false)
	raw := indented(t, vsa(t, bundletest.NewTSA(t), d, "PASSED"))
	h1, err := AttachCosignAtt(d, raw, false, Registry{})
	require.NoError(t, err)
	h2, err := AttachCosignAtt(d, raw, true, Registry{})
	require.NoError(t, err)
	require.Equal(t, h1, h2)
	layers, _ := cosignLayers(t, d)
	require.Len(t, layers, 1)
}

func TestCosignAttReplaceDropsOnlyStrictlyOlderVSAs(t *testing.T) {
	d := pushImage(t, false)
	s := newSigner(t)
	reg := Registry{Trust: s.trust(t)}
	old := indented(t, s.vsa(t, d, "PASSED"))
	other, _ := bundletest.Signed(t, s.tsa, hexOf(d), "https://slsa.dev/provenance/v1", map[string]any{})
	otherRaw := indented(t, other)
	newer := indented(t, s.vsa(t, d, "FAILED"))
	newest := s.vsa(t, d, "PASSED")

	for _, raw := range [][]byte{old, otherRaw} {
		_, err := AttachCosignAtt(d, raw, false, reg)
		require.NoError(t, err)
	}
	_, err := AttachCosignAtt(d, newer, true, reg)
	require.NoError(t, err)
	layers, _ := cosignLayers(t, d)
	require.Equal(t, [][]byte{otherRaw, newer}, layers, "the older VSA goes, another predicate type stays")

	// An older verdict, attached late with --replace, is stale: it removes
	// nothing newer and is not written beside it, so no reader finds the
	// older PASSED next to the newer FAILED.
	_, err = AttachCosignAtt(d, old, true, reg)
	require.ErrorIs(t, err, ErrStaleVerdict)
	layers, _ = cosignLayers(t, d)
	require.Equal(t, [][]byte{otherRaw, newer}, layers)

	_, err = AttachCosignAtt(d, indented(t, newest), true, reg)
	require.NoError(t, err)
	layers, _ = cosignLayers(t, d)
	require.Equal(t, [][]byte{otherRaw, indented(t, newest)}, layers)
}

// A later VSA on the tag by an untrusted signer has no say in the order
// (8c rule 6): it cannot make a legitimate --replace stale.
func TestCosignAttForgedLaterVerdictDoesNotMakeAReplaceStale(t *testing.T) {
	d := pushImage(t, false)
	legit, forger := newSigner(t), newSigner(t)
	mine := indented(t, legit.vsa(t, d, "FAILED"))
	forged := indented(t, forger.vsa(t, d, "PASSED"))
	_, err := AttachCosignAtt(d, forged, false, Registry{})
	require.NoError(t, err)
	_, err = AttachCosignAtt(d, mine, true, Registry{Trust: legit.trust(t)})
	require.NoError(t, err)
	layers, _ := cosignLayers(t, d)
	require.Equal(t, [][]byte{forged, mine}, layers, "the FAILED is written; the forged one is not ordered, so stays")
}

// With no trust an unreadable layer could not have refused the verdict had it
// read, so it does not refuse it unread either (refuseStale, the referrers
// sibling).
func TestCosignAttUnreadableLayerDoesNotRefuseWithoutTrust(t *testing.T) {
	d := pushImage(t, false)
	s := newSigner(t)
	held := indented(t, s.vsa(t, d, "FAILED"))
	_, err := AttachCosignAtt(d, held, false, Registry{})
	require.NoError(t, err)
	rt := blobGone{base: remote.DefaultTransport, suffix: "/blobs/" + blob(held, dsseLayerType).digest.String()}

	passed := indented(t, s.vsa(t, d, "PASSED"))
	_, err = AttachCosignAtt(d, passed, true, Registry{Transport: rt})
	require.NoError(t, err)
	layers, _ := cosignLayers(t, d)
	require.Equal(t, [][]byte{held, passed}, layers, "the PASSED is written and the unread layer stays")
}

// A layer --replace cannot read may be a newer FAILED: a verdict that may
// admit is not written beside it, and a FAILED is.
func TestCosignAttUnreadableLayerRefusesOnlyAVerdictThatMayAdmit(t *testing.T) {
	d := pushImage(t, false)
	s := newSigner(t)
	held := indented(t, s.vsa(t, d, "FAILED"))
	_, err := AttachCosignAtt(d, held, false, Registry{})
	require.NoError(t, err)
	rt := blobGone{base: remote.DefaultTransport, suffix: "/blobs/" + blob(held, dsseLayerType).digest.String()}
	reg := Registry{Transport: rt, Trust: s.trust(t)}

	_, err = AttachCosignAtt(d, indented(t, s.vsa(t, d, "PASSED")), true, reg)
	require.ErrorIs(t, err, ErrUnreadNewer)
	layers, _ := cosignLayers(t, d)
	require.Equal(t, [][]byte{held}, layers, "nothing was written")

	failed := indented(t, s.vsa(t, d, "FAILED"))
	_, err = AttachCosignAtt(d, failed, true, reg)
	require.NoError(t, err)
	layers, _ = cosignLayers(t, d)
	require.Equal(t, [][]byte{held, failed}, layers, "the FAILED is written; the unreadable layer stays")
}

// The envelope's bytes already in the tag under another media type are not
// the attestation: fetch (and cosign) read only DSSE layers, so attach adds
// its own DSSE layer instead of reporting the unreadable one as attached.
func TestCosignAttIsNotSatisfiedBySameBytesOfAnotherType(t *testing.T) {
	d := pushImage(t, false)
	tsa := bundletest.NewTSA(t)
	env := vsa(t, tsa, d, "PASSED")
	raw := indented(t, env)
	wrong := blob(raw, "application/json")
	m, cfg, err := attManifest(attImage{}, nil, wrong, bundletest.VSAType, false)
	require.NoError(t, err)
	m = []byte(strings.Replace(string(m), string(dsseLayerType), "application/json", 1))
	for _, x := range []blobInfo{cfg, wrong} {
		require.NoError(t, writeBlob(d, x))
	}
	require.NoError(t, remote.Put(attTag(d), rawManifest{m}))
	got, err := FetchCosignAtt(d, bundletest.VSAType, Registry{})
	require.NoError(t, err)
	require.Empty(t, got, "the json layer is not read as an envelope")

	for _, replace := range []bool{false, true} {
		_, err = AttachCosignAtt(d, raw, replace, Registry{})
		require.NoError(t, err)
		got, err = FetchCosignAtt(d, bundletest.VSAType, Registry{})
		require.NoError(t, err)
		require.Equal(t, []dsse.Envelope{env}, got, "replace: %v", replace)
	}
}

func TestCosignAttFailsLoudlyOnAConcurrentWriter(t *testing.T) {
	for _, when := range []string{"before the put", "after the put"} {
		t.Run(when, func(t *testing.T) {
			d := pushImage(t, false)
			tsa := bundletest.NewTSA(t)
			peer := indented(t, vsa(t, tsa, d, "FAILED"))
			mine := indented(t, vsa(t, tsa, d, "PASSED"))
			hook := &beforeAttPut
			if when == "after the put" {
				hook = &afterAttPut
			}
			saved := *hook
			t.Cleanup(func() { *hook = saved })
			*hook = func() {
				*hook = saved // the peer runs once, unhooked
				_, err := AttachCosignAtt(d, peer, false, Registry{})
				require.NoError(t, err)
			}
			_, err := AttachCosignAtt(d, mine, false, Registry{})
			require.ErrorIs(t, err, ErrConcurrentAttach)
			require.ErrorIs(t, err, ErrNotConfirmed)
			require.ErrorContains(t, err, "concurrent attach detected; re-run")

			// The re-run starts from a fresh read and keeps the peer's write.
			_, err = AttachCosignAtt(d, mine, false, Registry{})
			require.NoError(t, err)
			got, err := FetchCosignAtt(d, bundletest.VSAType, Registry{})
			require.NoError(t, err)
			require.Len(t, got, 2)
		})
	}
}

func TestCosignAttRefusesAnEnvelopeAboutAnotherImage(t *testing.T) {
	d := pushImage(t, false)
	other := pushImage(t, false)
	_, err := AttachCosignAtt(d, indented(t, vsa(t, bundletest.NewTSA(t), other, "PASSED")), false, Registry{})
	require.ErrorContains(t, err, "does not name "+d.DigestStr())
	_, err = remote.Head(attTag(d))
	require.Error(t, err, "nothing written")
}

func TestCosignAttKeepsALayerItCannotRead(t *testing.T) {
	d := pushImage(t, false)
	tsa := bundletest.NewTSA(t)
	junk := []byte("not json")
	// A foreign writer's layer of the DSSE type that cilock cannot parse.
	_, err := AttachCosignAtt(d, indented(t, vsa(t, tsa, d, "PASSED")), false, Registry{})
	require.NoError(t, err)
	before, err := readAtt(d, Registry{})
	require.NoError(t, err)
	m, cfg, err := attManifest(before, []int{0}, blob(junk, dsseLayerType), bundletest.VSAType, false)
	require.NoError(t, err)
	for _, x := range []blobInfo{cfg, blob(junk, dsseLayerType)} {
		require.NoError(t, writeBlob(d, x))
	}
	require.NoError(t, remote.Put(attTag(d), rawManifest{m}))

	_, err = AttachCosignAtt(d, indented(t, vsa(t, tsa, d, "FAILED")), true, Registry{})
	require.NoError(t, err)
	layers, _ := cosignLayers(t, d)
	require.Len(t, layers, 2, "the older VSA goes; the unreadable layer stays")
	require.Equal(t, junk, layers[0])
}

func writeBlob(d name.Digest, x blobInfo) error {
	return remote.WriteLayer(d.Context(), static.NewLayer(x.b, x.mt))
}

// A registry that answers the referrers path with a fixed status, and serves
// everything else from an in-process registry without the API.
func stubReferrers(t *testing.T, status int, ctype string) name.Digest {
	t.Helper()
	reg := registry.New(registry.WithReferrersSupport(false), registry.Logger(log.New(io.Discard, "", 0)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/referrers/") {
			if ctype != "" {
				w.Header().Set("Content-Type", ctype)
			}
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"schemaVersion":2,"manifests":[]}`))
			return
		}
		reg.ServeHTTP(w, r)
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

func TestDetectRoute(t *testing.T) {
	for _, tc := range []struct {
		name          string
		d             func(t *testing.T) name.Digest
		route, reason string
		err           string
	}{
		{"api", func(t *testing.T) name.Digest { return pushImage(t, true) }, RouteReferrers, "with an OCI index", ""},
		{"no api", func(t *testing.T) name.Digest { return pushImage(t, false) }, RouteCosignAtt, "answered 404", ""},
		{"405", func(t *testing.T) name.Digest { return stubReferrers(t, 405, "") }, RouteCosignAtt, "SigstoreBundle errors", ""},
		{"200 json", func(t *testing.T) name.Digest { return stubReferrers(t, 200, "application/json") }, RouteCosignAtt, "does not read as the referrers API", ""},
		{"401", func(t *testing.T) name.Digest { return stubReferrers(t, 401, "") }, "", "", "401"},
		{"403", func(t *testing.T) name.Digest { return stubReferrers(t, 403, "") }, "", "", "403"},
		{"500", func(t *testing.T) name.Digest { return stubReferrers(t, 500, "") }, "", "", "500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := DetectRoute(tc.d(t), Registry{})
			if tc.err != "" {
				require.ErrorContains(t, err, tc.err, "never a fallback")
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.route, r.Name)
			require.Equal(t, KyvernoTypeOf(tc.route), r.KyvernoType)
			require.Contains(t, r.Reason, tc.reason)
		})
	}
}

func TestDetectRouteRefusesAMissingImage(t *testing.T) {
	d := pushImage(t, true)
	missing := d.Context().Digest("sha256:" + strings.Repeat("0", 64))
	_, err := DetectRoute(missing, Registry{})
	require.ErrorContains(t, err, "image")
}

func TestDetectRouteNamesAnAttTagAlreadyHoldingEvidence(t *testing.T) {
	d := pushImage(t, true)
	_, err := AttachCosignAtt(d, indented(t, vsa(t, bundletest.NewTSA(t), d, "PASSED")), false, Registry{})
	require.NoError(t, err)
	r, err := DetectRoute(d, Registry{})
	require.NoError(t, err)
	require.Equal(t, RouteReferrers, r.Name)
	require.Equal(t, []string{RouteCosignAtt}, r.Also, "a FAILED must go where the PASSED is")
}

// fallbackBundle writes a cilock bundle referrer of d the way an older tool
// or a hand push would on a registry without the API: ggcr files it in the
// sha256-<hex> fallback tag index, where Kyverno type SigstoreBundle reads it.
func fallbackBundle(t *testing.T, d name.Digest, env dsse.Envelope) {
	t.Helper()
	r, _, err := prepare(d, env, Registry{}, ocibundle.Options{})
	require.NoError(t, err)
	_, err = r.write(d, Registry{})
	require.NoError(t, err)
	got, route, err := Referrers(d, Registry{})
	require.NoError(t, err)
	require.Equal(t, RouteFallbackIndex, route)
	require.Len(t, got, 1, "the fallback index holds the bundle")
}

// Without the API, ggcr and so Kyverno still read bundles from the fallback
// tag index. A PASSED there stays readable whatever .att says, and cilock
// cannot edit that index, so the route is refused rather than reported as
// cosign-att, for every answer that sends ggcr to the fallback tag.
func TestDetectRouteRefusesWhenTheFallbackIndexHoldsABundle(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		ctype  string
	}{
		{"404", http.StatusNotFound, ""},
		{"200 json", http.StatusOK, "application/json"},
		{"400", http.StatusBadRequest, ""},
		{"406", http.StatusNotAcceptable, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tsa := bundletest.NewTSA(t)
			d := stubReferrersAfter(t, tc.status, tc.ctype, func(d name.Digest) {
				fallbackBundle(t, d, vsa(t, tsa, d, "PASSED"))
			})

			_, err := DetectRoute(d, Registry{})
			require.ErrorIs(t, err, ErrFallbackIndexHeld)
			_, err = RouteFor(d, vsa(t, tsa, d, "FAILED"), Registry{})
			require.ErrorIs(t, err, ErrFallbackIndexHeld)

			other, _ := bundletest.Signed(t, tsa, hexOf(d), "https://slsa.dev/provenance/v1", map[string]any{})
			r, err := RouteFor(d, other, Registry{})
			require.NoError(t, err, "a policy for another predicate type does not read the VSA")
			require.Equal(t, RouteCosignAtt, r.Name)
		})
	}
}

// stubReferrersAfter is stubReferrers whose referrers path answers 404 while
// setup runs, so ggcr's writer keeps the fallback tag index (it does so only
// on a 404 or 400), and status and ctype after it.
func stubReferrersAfter(t *testing.T, status int, ctype string, setup func(name.Digest)) name.Digest {
	t.Helper()
	var mu sync.Mutex
	st, ct := http.StatusNotFound, ""
	reg := registry.New(registry.WithReferrersSupport(false), registry.Logger(log.New(io.Discard, "", 0)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/referrers/") {
			mu.Lock()
			s, c := st, ct
			mu.Unlock()
			if c != "" {
				w.Header().Set("Content-Type", c)
			}
			w.WriteHeader(s)
			_, _ = w.Write([]byte(`{"schemaVersion":2,"manifests":[]}`))
			return
		}
		reg.ServeHTTP(w, r)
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
	setup(d)
	mu.Lock()
	st, ct = status, ctype
	mu.Unlock()
	return d
}

// A fallback index holding only another tool's referrer is not evidence a
// cilock policy reads.
func TestDetectRouteIgnoresAFallbackIndexWithoutBundles(t *testing.T) {
	d := pushImage(t, false)
	pushReferrer(t, d, "application/spdx+json", "application/spdx+json", []byte(`{"spdxVersion":"SPDX-2.3"}`))
	r, err := DetectRoute(d, Registry{})
	require.NoError(t, err)
	require.Equal(t, RouteCosignAtt, r.Name)
	require.Empty(t, r.Also)
}

// With --replace and nothing removable, a full tag must not grow past what
// readAtt accepts: a write that succeeds and then makes every later fetch and
// replace fail leaves a tag only a hand delete can recover.
func TestCosignAttReplaceNeverWritesPastTheReadCap(t *testing.T) {
	d := pushImage(t, false)
	// maxAttLayers layers no replace may remove: none is a VSA about d.
	before := attImage{}
	var last blobInfo
	for i := 0; i < maxAttLayers; i++ {
		l := blob([]byte(`{"n":`+strconv.Itoa(i)+`}`), dsseLayerType)
		require.NoError(t, writeBlob(d, l))
		if i == maxAttLayers-1 {
			last = l
			break
		}
		ld, err := json.Marshal(v1.Descriptor{MediaType: dsseLayerType, Digest: l.digest, Size: l.size})
		require.NoError(t, err)
		before.layers = append(before.layers, ld)
		before.diffIDs = append(before.diffIDs, l.digest)
	}
	keep := make([]int, len(before.layers))
	for i := range keep {
		keep[i] = i
	}
	m, cfg, err := attManifest(before, keep, last, bundletest.VSAType, false)
	require.NoError(t, err)
	require.NoError(t, writeBlob(d, cfg))
	require.NoError(t, remote.Put(attTag(d), rawManifest{m}))
	full, err := readAtt(d, Registry{})
	require.NoError(t, err)
	require.Len(t, full.descs, maxAttLayers, "the tag is at the read cap")

	_, err = AttachCosignAtt(d, indented(t, vsa(t, bundletest.NewTSA(t), d, "FAILED")), true, Registry{})
	require.ErrorContains(t, err, "read cap")
	after, err := readAtt(d, Registry{})
	require.NoError(t, err, "the tag stays readable")
	require.Equal(t, full.digest, after.digest, "nothing was written")
}
