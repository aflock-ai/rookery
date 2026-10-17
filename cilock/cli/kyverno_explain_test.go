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

// jade:ring local

package cli

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/slsa"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/stretchr/testify/require"
)

var (
	explainNow    = time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	explainDigest = "sha256:" + strings.Repeat("ab", 32)
)

type explainKey struct {
	priv *ecdsa.PrivateKey
	v    cryptoutil.Verifier
}

func newExplainKey(t *testing.T) explainKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	v, err := cryptoutil.NewVerifier(&k.PublicKey)
	require.NoError(t, err)
	return explainKey{priv: k, v: v}
}

// vsaBundle signs a VSA statement for subjectDigest and returns it as the
// Sigstore bundle bytes `cilock attach` writes.
func vsaBundle(t *testing.T, k explainKey, predicateType, subjectDigest, result string, verified time.Time) []byte {
	t.Helper()
	pred, err := json.Marshal(slsa.VerificationSummary{
		Verifier:           slsa.Verifier{ID: slsa.PolicyVerifierID},
		TimeVerified:       verified,
		ResourceURI:        "oci://registry.example.com/acme/app",
		Policy:             slsa.ResourceDescriptor{URI: "https://witness.testifysec.com/policy/v0.1", Digest: cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: strings.Repeat("9f", 32)}},
		VerificationResult: slsa.VerificationResult(result),
		VerifiedLevels:     slsa.VerifiedLevelsFor(slsa.VerificationResult(result)),
	})
	require.NoError(t, err)
	return predicateBundle(t, k, predicateType, subjectDigest, pred)
}

// predicateBundle signs an in-toto statement carrying pred, verbatim, for
// subjectDigest.
func predicateBundle(t *testing.T, k explainKey, predicateType, subjectDigest string, pred []byte) []byte {
	t.Helper()
	_, hex, _ := strings.Cut(subjectDigest, ":")
	stmt, err := intoto.NewStatementV1(predicateType, pred, map[string]cryptoutil.DigestSet{
		"artifact:" + subjectDigest: {cryptoutil.DigestValue{Hash: crypto.SHA256}: hex},
	})
	require.NoError(t, err)
	body, err := json.Marshal(stmt)
	require.NoError(t, err)
	return signedBundle(t, k, body)
}

// signedBundle signs body, whatever it holds, as an in-toto DSSE payload.
func signedBundle(t *testing.T, k explainKey, body []byte) []byte {
	t.Helper()
	signer, err := cryptoutil.NewSigner(k.priv)
	require.NoError(t, err)
	env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(body), dsse.SignWithSigners(signer))
	require.NoError(t, err)
	b, err := ocibundle.FromEnvelope(env)
	require.NoError(t, err)
	return b
}

func refsN(n int) []referrer {
	out := make([]referrer, n)
	for i := range out {
		out[i] = referrer{Digest: fmt.Sprintf("sha256:%064x", i), ArtifactType: "application/vnd.example.sbom"}
	}
	return out
}

func TestExplainKyvernoTellsApartWhatKyvernoReportsWithOneMessage(t *testing.T) {
	trusted, other := newExplainKey(t), newExplainKey(t)
	keys := []cryptoutil.Verifier{trusted.v}
	fresh, stale := explainNow.Add(-time.Hour), explainNow.Add(-800*time.Hour)
	b := func(k explainKey, digest, result string, at time.Time) fetchedBundle {
		return fetchedBundle{Digest: "sha256:" + strings.Repeat("0", 63) + "1", Bytes: vsaBundle(t, k, slsa.VerificationSummaryPredicate, digest, result, at)}
	}
	cases := []struct {
		name      string
		refs      []referrer
		bundles   []fetchedBundle
		admit     bool
		incomplet bool
		reason    string
	}{
		{"admit", refsN(1), []fetchedBundle{b(trusted, explainDigest, "PASSED", fresh)}, true, false, "would admit"},
		{"no VSA attached", refsN(3), nil, false, false, "no VSA is attached"},
		{"unknown key", refsN(1), []fetchedBundle{b(other, explainDigest, "PASSED", fresh)}, false, false, "none is signed by a trusted key"},
		{"failed", refsN(1), []fetchedBundle{b(trusted, explainDigest, "FAILED", fresh)}, false, false, "says FAILED"},
		{"too old", refsN(1), []fetchedBundle{b(trusted, explainDigest, "PASSED", stale)}, false, false, "over the 720h0m0s window"},
		{"over the referrer limit", refsN(51), []fetchedBundle{b(trusted, explainDigest, "PASSED", fresh)}, false, false, "51 referrers"},
		{"exactly the limit admits", refsN(50), []fetchedBundle{b(trusted, explainDigest, "PASSED", fresh)}, true, false, "would admit"},
		{"another image's VSA", refsN(1), []fetchedBundle{b(trusted, "sha256:"+strings.Repeat("cd", 32), "PASSED", fresh)}, false, false, "none holds a verifiable VSA"},
		// Kyverno skips a bundle it cannot verify and requires every one it can.
		{"untrusted FAILED beside trusted PASSED admits", refsN(2), []fetchedBundle{b(trusted, explainDigest, "PASSED", fresh), b(other, explainDigest, "FAILED", fresh)}, true, false, "would admit"},
		{"trusted FAILED beside trusted PASSED denies", refsN(2), []fetchedBundle{b(trusted, explainDigest, "PASSED", fresh), b(trusted, explainDigest, "FAILED", fresh)}, false, false, "says FAILED"},
		{"unreadable bundle is not a verdict", refsN(2), []fetchedBundle{b(trusted, explainDigest, "PASSED", fresh), {Digest: "sha256:ff", Err: errors.New("401 unauthorized")}}, false, true, "could not be read"},
		{"not a bundle", refsN(1), []fetchedBundle{{Digest: "sha256:ee", Bytes: []byte(`{"mediaType":"x"}`)}}, false, false, "none holds a verifiable VSA"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ex := explainKyverno(explainDigest, tc.refs, tc.bundles, keys, "", 720*time.Hour, explainNow)
			require.Equal(t, tc.admit, ex.Admit, ex.Reason)
			require.Equal(t, tc.incomplet, ex.Incomplete, ex.Reason)
			require.Contains(t, ex.Reason, tc.reason)
		})
	}
}

func TestExplainKyvernoMirrorsThePolicyPinAndANoFreshnessPolicy(t *testing.T) {
	k := newExplainKey(t)
	keys := []cryptoutil.Verifier{k.v}
	old := fetchedBundle{Digest: "sha256:aa", Bytes: vsaBundle(t, k, slsa.VerificationSummaryPredicate, explainDigest, "PASSED", explainNow.Add(-5000*time.Hour))}
	// maxAge 0: platform Enforce's VSA rule has no freshness condition.
	ex := explainKyverno(explainDigest, refsN(1), []fetchedBundle{old}, keys, "", 0, explainNow)
	require.True(t, ex.Admit, ex.Reason)
	require.Contains(t, ex.Reason, "no freshness window")

	want := strings.Repeat("0", 64)
	ex = explainKyverno(explainDigest, refsN(1), []fetchedBundle{old}, keys, want, 0, explainNow)
	require.False(t, ex.Admit)
	require.Contains(t, ex.Reason, "verified against another policy")
	got := ex.Bundles[0].PolicyDigest
	require.Len(t, got, 64, "the test VSA's policy digest is read from the predicate")
	ex = explainKyverno(explainDigest, refsN(1), []fetchedBundle{old}, keys, got, 0, explainNow)
	require.True(t, ex.Admit, ex.Reason)
}

func TestExplainKyvernoRefusesAStatementThatIsNotAVSA(t *testing.T) {
	k := newExplainKey(t)
	bundle := fetchedBundle{Digest: "sha256:aa", Bytes: vsaBundle(t, k, "https://slsa.dev/provenance/v1", explainDigest, "PASSED", explainNow)}
	ex := explainKyverno(explainDigest, refsN(1), []fetchedBundle{bundle}, []cryptoutil.Verifier{k.v}, "", time.Hour, explainNow)
	require.False(t, ex.Admit)
	require.Contains(t, ex.Bundles[0].Problem, "not a VSA")
}

// A bundle the trusted keys verify is the operator's own signed claim about
// the image. If its payload or VSA predicate does not decode, explain cannot
// read what it says, so it must never fall out of the set Kyverno requires to
// pass: beside a good PASSED VSA, every malformed shape below has to deny, with
// and without a freshness window (Codex, #13447).
func TestExplainKyvernoDeniesATrustedVSAItCannotDecode(t *testing.T) {
	k := newExplainKey(t)
	keys := []cryptoutil.Verifier{k.v}
	good := fetchedBundle{Digest: "sha256:aa", Bytes: vsaBundle(t, k, slsa.VerificationSummaryPredicate, explainDigest, "PASSED", explainNow.Add(-time.Hour))}
	malformed := map[string][]byte{
		"FAILED with a timeVerified that is not a time": predicateBundle(t, k, slsa.VerificationSummaryPredicate, explainDigest, []byte(`{"verificationResult":"FAILED","timeVerified":"yesterday"}`)),
		"verificationResult that is not a string":       predicateBundle(t, k, slsa.VerificationSummaryPredicate, explainDigest, []byte(`{"verificationResult":0,"timeVerified":"2026-10-16T11:00:00Z"}`)),
		"PASSED with a policy that is not an object":    predicateBundle(t, k, slsa.VerificationSummaryPredicate, explainDigest, []byte(`{"verificationResult":"PASSED","timeVerified":"2026-10-16T11:00:00Z","policy":"pinned"}`)),
		"signed payload that is not a statement":        signedBundle(t, k, []byte(`not json`)),
	}
	for name, raw := range malformed {
		for _, maxAge := range []time.Duration{0, 720 * time.Hour} {
			t.Run(fmt.Sprintf("%s/maxAge=%s", name, maxAge), func(t *testing.T) {
				bad := fetchedBundle{Digest: "sha256:bb", Bytes: raw}
				ex := explainKyverno(explainDigest, refsN(2), []fetchedBundle{good, bad}, keys, "", maxAge, explainNow)
				require.False(t, ex.Admit, ex.Reason)
				require.Contains(t, ex.Reason, "signed by a trusted key but", ex.Reason)
				require.Contains(t, ex.Reason, "sha256:bb")
			})
		}
	}
}

// Kyverno counts referrers of every type before it reads any bundle, so an
// image over the limit is denied without one bundle being downloaded.
func TestRegistryReferrersFetchesNoBundleOverTheReferrerLimit(t *testing.T) {
	d, push := referrerRegistry(t)
	k := newExplainKey(t)
	push(ocibundle.MediaType, vsaBundle(t, k, slsa.VerificationSummaryPredicate, d.DigestStr(), "PASSED", explainNow))
	for i := 0; i < kyvernoReferrerLimit; i++ {
		push("application/vnd.example.sbom", []byte(fmt.Sprintf(`{"n":%d}`, i)))
	}
	refs, bundles, err := registryReferrers{ctx: context.Background()}.read(d)
	require.NoError(t, err)
	require.Len(t, refs, kyvernoReferrerLimit+1)
	require.Empty(t, bundles, "no bundle is fetched once the referrer count is over the limit")
	ex := explainKyverno(d.DigestStr(), refs, bundles, []cryptoutil.Verifier{k.v}, "", 720*time.Hour, explainNow.Add(time.Hour))
	require.False(t, ex.Admit)
	require.Contains(t, ex.Reason, fmt.Sprintf("%d referrers", kyvernoReferrerLimit+1))
}

// A bundle layer over Kyverno's 10 MiB cap is unreadable, never its first
// 10 MiB: a valid signed bundle padded to the cap and followed by anything
// else would otherwise verify from the truncated prefix (Codex, #13447).
func TestReadBundleLayerRefusesOverTheCapRatherThanTruncating(t *testing.T) {
	k := newExplainKey(t)
	valid := vsaBundle(t, k, slsa.VerificationSummaryPredicate, explainDigest, "PASSED", explainNow.Add(-time.Hour))
	atCap := append(append([]byte{}, valid...), bytes.Repeat([]byte(" "), maxBundleBytes-len(valid))...)
	got, err := readBundleLayer(bytes.NewReader(atCap))
	require.NoError(t, err, "exactly the cap is readable")
	require.Len(t, got, maxBundleBytes)

	over := append(append([]byte{}, atCap...), []byte("garbage")...)
	_, err = readBundleLayer(bytes.NewReader(over))
	require.ErrorContains(t, err, "over the")
	ex := explainKyverno(explainDigest, refsN(1), []fetchedBundle{{Digest: "sha256:cc", Err: err}}, []cryptoutil.Verifier{k.v}, "", 720*time.Hour, explainNow)
	require.False(t, ex.Admit)
	require.True(t, ex.Incomplete, ex.Reason)
}

func TestLoadVerifierPEMsReadsEveryKeyAndRefusesAFileWithNone(t *testing.T) {
	dir := t.TempDir()
	var set bytes.Buffer
	for i := 0; i < 2; i++ {
		der, err := x509.MarshalPKIXPublicKey(&newExplainKey(t).priv.PublicKey)
		require.NoError(t, err)
		require.NoError(t, pem.Encode(&set, &pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	keys := filepath.Join(dir, "keys.pem")
	require.NoError(t, os.WriteFile(keys, set.Bytes(), 0o600))
	vs, err := loadVerifierPEMs([]string{keys})
	require.NoError(t, err)
	require.Len(t, vs, 2)

	empty := filepath.Join(dir, "empty.pem")
	require.NoError(t, os.WriteFile(empty, []byte("not a key\n"), 0o600))
	_, err = loadVerifierPEMs([]string{empty})
	require.ErrorContains(t, err, "holds no PEM public key")
}

// A key file explain cannot read whole must refuse, never load the keys it
// could read: a dropped key's FAILED VSA would then go unseen beside a kept
// key's PASSED one and explain would say admit (Codex, #13447). Every way a
// block can be cut or mangled, before, between or after good keys, refuses.
func TestLoadVerifierPEMsRefusesAFileWithAnyBrokenBlock(t *testing.T) {
	der, err := x509.MarshalPKIXPublicKey(&newExplainKey(t).priv.PublicKey)
	require.NoError(t, err)
	good := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	truncated := good[:len(good)/2]
	noEnd := strings.Replace(good, "-----END PUBLIC KEY-----\n", "", 1)
	badBody := strings.Replace(good, "\n", "\n!!!!\n", 2)
	cases := map[string]string{
		"good then truncated":      good + truncated,
		"truncated then good":      truncated + "\n" + good,
		"good, no END, good":       good + noEnd + good,
		"good then corrupt body":   good + badBody,
		"corrupt body between two": good + badBody + good,
	}
	dir := t.TempDir()
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".pem")
			require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
			vs, err := loadVerifierPEMs([]string{p})
			require.Error(t, err, "loaded %d key(s) from a file with a broken block", len(vs))
			require.ErrorContains(t, err, "incomplete or malformed PEM block")
		})
	}
}

// referrerRegistry starts go-containerregistry's in-process registry with one
// image in it, and returns the image's digest reference plus a function that
// attaches a referrer of the given artifact type to it.
func referrerRegistry(t *testing.T) (name.Digest, func(artifactType string, body []byte)) {
	t.Helper()
	srv := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")

	img, err := random.Image(64, 1)
	require.NoError(t, err)
	repo, err := name.NewRepository(host + "/acme/app")
	require.NoError(t, err)
	require.NoError(t, remote.Write(repo.Tag("v1"), img))
	imgDigest, err := img.Digest()
	require.NoError(t, err)
	mf, err := img.RawManifest()
	require.NoError(t, err)
	mt, err := img.MediaType()
	require.NoError(t, err)
	subject := v1.Descriptor{MediaType: mt, Digest: imgDigest, Size: int64(len(mf))}

	push := func(artifactType string, body []byte) {
		layer := static.NewLayer(body, types.MediaType(artifactType))
		ref, err := mutate.AppendLayers(mutate.MediaType(empty.Image, types.OCIManifestSchema1), layer)
		require.NoError(t, err)
		ref = mutate.ConfigMediaType(ref, types.MediaType(artifactType))
		withSubject, ok := mutate.Subject(ref, subject).(v1.Image)
		require.True(t, ok)
		d, err := withSubject.Digest()
		require.NoError(t, err)
		require.NoError(t, remote.Write(repo.Digest(d.String()), withSubject))
	}
	return repo.Digest(imgDigest.String()), push
}

// TestRegistryReferrersReadsBundlesThroughTheReferrersAPI runs the registry
// adapter against go-containerregistry's in-process registry: an image, one
// VSA bundle referrer and one unrelated referrer. The unrelated one counts
// toward Kyverno's limit and is not fetched.
func TestRegistryReferrersReadsBundlesThroughTheReferrersAPI(t *testing.T) {
	d, push := referrerRegistry(t)
	k := newExplainKey(t)
	push(ocibundle.MediaType, vsaBundle(t, k, slsa.VerificationSummaryPredicate, d.DigestStr(), "PASSED", explainNow))
	push("application/vnd.example.sbom", []byte(`{}`))

	refs, bundles, err := registryReferrers{ctx: context.Background()}.read(d)
	require.NoError(t, err)
	require.Len(t, refs, 2)
	require.Len(t, bundles, 1)
	require.NoError(t, bundles[0].Err)
	ex := explainKyverno(d.DigestStr(), refs, bundles, []cryptoutil.Verifier{k.v}, "", 720*time.Hour, explainNow.Add(time.Hour))
	require.True(t, ex.Admit, ex.Reason)
}
