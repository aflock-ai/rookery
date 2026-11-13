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

package docker

import (
	"archive/tar"
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/require"
)

const (
	spdxType  = "https://spdx.dev/Document"
	slsaV02   = "https://slsa.dev/provenance/v0.2"
	inTotoMT  = "application/vnd.in-toto+json"
	indexMT   = "application/vnd.oci.image.index.v1+json"
	manifMT   = "application/vnd.oci.image.manifest.v1+json"
	refTypeKy = "vnd.docker.reference.type"
	refDigKy  = "vnd.docker.reference.digest"
)

// stmtSpec describes one in-toto statement attached to one image manifest.
type stmtSpec struct {
	predicateType string
	predicate     map[string]any
	subject       string // overrides the image manifest digest the statement names
	mutate        func(st map[string]any)
}

type imgSpec struct {
	sbom, prov []stmtSpec
	ref        string                 // names a manifest that is not in the index
	imgEntry   func(d map[string]any) // rewrites the image's descriptor in the index
	attEntry   func(d map[string]any) // rewrites its attestation manifest descriptors
}

func spdx(n int) stmtSpec {
	pk := make([]any, n)
	for i := range pk {
		pk[i] = map[string]any{"name": "p"}
	}
	return stmtSpec{predicateType: spdxType, predicate: map[string]any{"spdxVersion": "SPDX-2.3", "packages": pk}}
}

func prov(max bool) stmtSpec {
	p := map[string]any{"builder": map[string]any{"id": ""}, "buildType": "https://mobyproject.org/buildkit@v1"}
	if max {
		p["buildConfig"] = map[string]any{"llbDefinition": []any{}}
	}
	return stmtSpec{predicateType: slsaV02, predicate: p}
}

type builtLayout struct {
	path        string
	indexDigest string
	images      []string // image manifest digests (hex)
}

type layoutBuilder struct {
	blobs map[string][]byte
}

func (b *layoutBuilder) add(raw []byte) string {
	sum := sha256.Sum256(raw)
	h := hex.EncodeToString(sum[:])
	b.blobs[h] = raw
	return h
}

func (b *layoutBuilder) addJSON(v any) (string, int) {
	raw, _ := json.Marshal(v)
	return b.add(raw), len(raw)
}

// buildLayout writes an OCI image-layout tar shaped like BuildKit's type=oci output with attestations.
// tamper, when set, rewrites a blob's bytes after it was named by its digest.
func buildLayout(t *testing.T, imgs []imgSpec, tamper func(name string, raw []byte) []byte) builtLayout {
	t.Helper()
	b := &layoutBuilder{blobs: map[string][]byte{}}
	var entries []any
	images := make([]string, 0, len(imgs))
	for i, im := range imgs {
		arch := []string{"amd64", "arm64"}[i%2]
		cfg, cl := b.addJSON(map[string]any{"os": "linux", "architecture": arch})
		mh, ml := b.addJSON(map[string]any{"schemaVersion": 2, "mediaType": manifMT,
			"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:" + cfg, "size": cl}, "layers": []any{}})
		images = append(images, mh)
		ie := map[string]any{"mediaType": manifMT, "digest": "sha256:" + mh, "size": ml,
			"platform": map[string]any{"os": "linux", "architecture": arch}}
		if im.imgEntry != nil {
			im.imgEntry(ie)
		}
		entries = append(entries, ie)
		// one attestation manifest per statement slot; two statements of one kind give two manifests for one image
		ref := mh
		if im.ref != "" {
			ref = im.ref
		}
		groups := [][]stmtSpec{im.sbom, im.prov}
		maxLen := 0
		for _, g := range groups {
			maxLen = max(maxLen, len(g))
		}
		for k := 0; k < maxLen; k++ {
			var layers []any
			for _, g := range groups {
				if k >= len(g) {
					continue
				}
				s := g[k]
				subj := ref
				if s.subject != "" {
					subj = s.subject
				}
				st := map[string]any{"_type": "https://in-toto.io/Statement/v0.1", "predicateType": s.predicateType,
					"subject": []any{map[string]any{"name": "_", "digest": map[string]any{"sha256": subj}}}, "predicate": s.predicate}
				if s.mutate != nil {
					s.mutate(st)
				}
				sh, sl := b.addJSON(st)
				layers = append(layers, map[string]any{"mediaType": inTotoMT, "digest": "sha256:" + sh, "size": sl,
					"annotations": map[string]any{"in-toto.io/predicate-type": s.predicateType}})
			}
			ah, al := b.addJSON(map[string]any{"schemaVersion": 2, "mediaType": manifMT,
				"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:" + cfg, "size": cl}, "layers": layers})
			ae := map[string]any{"mediaType": manifMT, "digest": "sha256:" + ah, "size": al,
				"platform":    map[string]any{"os": "unknown", "architecture": "unknown"},
				"annotations": map[string]any{refTypeKy: "attestation-manifest", refDigKy: "sha256:" + ref}}
			if im.attEntry != nil {
				im.attEntry(ae)
			}
			entries = append(entries, ae)
		}
	}
	ih, il := b.addJSON(map[string]any{"schemaVersion": 2, "mediaType": indexMT, "manifests": entries})
	root, _ := json.Marshal(map[string]any{"schemaVersion": 2, "manifests": []any{map[string]any{"mediaType": indexMT, "digest": "sha256:" + ih, "size": il}}})

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	put := func(name string, raw []byte) {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(raw)), Typeflag: tar.TypeReg}))
		_, err := tw.Write(raw)
		require.NoError(t, err)
	}
	put("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	put("index.json", root)
	for name, raw := range b.blobs {
		if tamper != nil {
			raw = tamper(name, raw)
		}
		put("blobs/sha256/"+name, raw)
	}
	require.NoError(t, tw.Close())
	p := filepath.Join(t.TempDir(), "image.tar")
	require.NoError(t, os.WriteFile(p, buf.Bytes(), 0o600))
	return builtLayout{path: p, indexDigest: ih, images: images}
}

type evProducer struct {
	products map[string]attestation.Product
}

func (p *evProducer) Name() string                                   { return "ev-producer" }
func (p *evProducer) Type() string                                   { return "ev" }
func (p *evProducer) RunType() attestation.RunType                   { return attestation.ProductRunType }
func (p *evProducer) Attest(_ *attestation.AttestationContext) error { return nil }
func (p *evProducer) Schema() *jsonschema.Schema                     { return nil }
func (p *evProducer) Products() map[string]attestation.Product       { return p.products }

// evContext registers the given files (product name -> {path on disk, mime}) as products of a finished run.
func evContext(t *testing.T, files map[string][2]string) *attestation.AttestationContext {
	t.Helper()
	hashes := []cryptoutil.DigestValue{{Hash: crypto.SHA256}}
	prods := map[string]attestation.Product{}
	dir := ""
	for name, f := range files {
		d, err := cryptoutil.CalculateDigestSetFromFile(f[0], hashes)
		require.NoError(t, err)
		prods[name] = attestation.Product{MimeType: f[1], Digest: d}
		dir = filepath.Dir(f[0])
	}
	ctx, err := attestation.NewContext("test", []attestation.Attestor{&evProducer{prods}},
		attestation.WithWorkingDir(dir), attestation.WithHashes(hashes))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	return ctx
}

func evidenceFor(t *testing.T, l builtLayout, digest string) Evidence {
	t.Helper()
	ctx := evContext(t, map[string][2]string{"image.tar": {l.path, "application/x-tar"}})
	return collectEvidence(ctx, digest)
}

func TestEvidencePresentBindsToImageManifest(t *testing.T) {
	l := buildLayout(t, []imgSpec{{sbom: []stmtSpec{spdx(1)}, prov: []stmtSpec{prov(true)}}}, nil)
	ev := evidenceFor(t, l, l.indexDigest)
	require.Equal(t, "oci-layout", ev.Source)
	require.Equal(t, StatusPresent, ev.SBOM.Status, ev.SBOM.Reason)
	require.Equal(t, StatusPresent, ev.Provenance.Status, ev.Provenance.Reason)
	require.Empty(t, ev.SBOM.Reason)
	require.Empty(t, ev.Provenance.Reason)
	require.True(t, ev.SBOM.Known() && ev.Provenance.Known())
	require.Equal(t, []string{l.images[0]}, ev.SBOM.SubjectSHA256)
	require.Len(t, ev.SBOM.StatementSHA256, 1)
}

func TestEvidenceAbsentWhenNoAttestations(t *testing.T) {
	l := buildLayout(t, []imgSpec{{}}, nil)
	ev := evidenceFor(t, l, l.indexDigest)
	require.Equal(t, StatusAbsent, ev.SBOM.Status)
	require.Equal(t, StatusAbsent, ev.Provenance.Status)
	require.False(t, ev.SBOM.Known())
	require.Equal(t, ModeUnknown, ev.Provenance.Mode)
}

func TestEvidenceUnavailableWithoutLayoutProduct(t *testing.T) {
	meta := filepath.Join(t.TempDir(), "meta.json")
	require.NoError(t, os.WriteFile(meta, []byte(`{"a":1}`), 0o600))
	ctx := evContext(t, map[string][2]string{"meta.json": {meta, "application/json"}})
	ev := collectEvidence(ctx, strings.Repeat("a", 64))
	require.Equal(t, "none", ev.Source)
	require.Equal(t, StatusUnavailable, ev.SBOM.Status)
	require.False(t, ev.SBOM.Known() || ev.Provenance.Known())
}

// G1: a statement whose subject is not the image manifest it hangs off is not that image's SBOM.
func TestEvidenceMismatchWhenStatementSubjectIsAnotherImage(t *testing.T) {
	bad := spdx(1)
	bad.subject = strings.Repeat("b", 64)
	l := buildLayout(t, []imgSpec{{sbom: []stmtSpec{bad}, prov: []stmtSpec{prov(true)}}}, nil)
	ev := evidenceFor(t, l, l.indexDigest)
	require.Equal(t, StatusMismatch, ev.SBOM.Status)
	require.False(t, ev.SBOM.Known())
	require.Empty(t, ev.SBOM.StatementSHA256, "a mismatched statement must not be exported as a subject")
	require.Equal(t, StatusPresent, ev.Provenance.Status, "the other kind is judged on its own")
}

// G1: an attestation manifest that names a manifest outside the index describes nothing we hold.
func TestEvidenceMismatchWhenAttestationNamesAManifestNotInTheIndex(t *testing.T) {
	l := buildLayout(t, []imgSpec{{ref: strings.Repeat("d", 64), sbom: []stmtSpec{spdx(1)}, prov: []stmtSpec{prov(true)}}}, nil)
	require.Equal(t, StatusMismatch, evidenceFor(t, l, l.indexDigest).SBOM.Status)
}

// G2: a layout that does not hold the built digest is somebody else's image.
func TestEvidenceMismatchWhenLayoutLacksBuiltDigest(t *testing.T) {
	l := buildLayout(t, []imgSpec{{sbom: []stmtSpec{spdx(1)}, prov: []stmtSpec{prov(true)}}}, nil)
	ev := evidenceFor(t, l, strings.Repeat("c", 64))
	require.Equal(t, StatusMismatch, ev.SBOM.Status)
	require.Equal(t, StatusMismatch, ev.Provenance.Status)
}

// G5: a blob whose bytes do not hash to its name does not exist for us.
func TestEvidenceUnreadableWhenBlobIsTampered(t *testing.T) {
	var tampered bool
	l := buildLayout(t, []imgSpec{{sbom: []stmtSpec{spdx(1)}, prov: []stmtSpec{prov(true)}}}, func(name string, raw []byte) []byte {
		if bytes.Contains(raw, []byte("spdxVersion")) {
			tampered = true
			return bytes.Replace(raw, []byte("SPDX-2.3"), []byte("SPDX-9.9"), 1)
		}
		return raw
	})
	require.True(t, tampered)
	ev := evidenceFor(t, l, l.indexDigest)
	require.Equal(t, StatusUnreadable, ev.SBOM.Status)
	require.Equal(t, StatusPresent, ev.Provenance.Status)
}

// G6: a statement over the cap is unreadable, not present and not silently dropped.
func TestEvidenceUnreadableWhenStatementOverCap(t *testing.T) {
	old := maxStatementBytes
	maxStatementBytes = 200
	t.Cleanup(func() { maxStatementBytes = old })
	l := buildLayout(t, []imgSpec{{sbom: []stmtSpec{spdx(30)}, prov: []stmtSpec{prov(true)}}}, nil)
	ev := evidenceFor(t, l, l.indexDigest)
	require.Equal(t, StatusUnreadable, ev.SBOM.Status)
	require.False(t, ev.SBOM.Known())
}

// G7: two different SBOM statements for one image is ambiguity, not "last one wins".
func TestEvidenceMismatchWhenTwoSBOMsClaimOneImage(t *testing.T) {
	l := buildLayout(t, []imgSpec{{sbom: []stmtSpec{spdx(1), spdx(2)}, prov: []stmtSpec{prov(true)}}}, nil)
	ev := evidenceFor(t, l, l.indexDigest)
	require.Equal(t, StatusMismatch, ev.SBOM.Status)
}

// Multi-platform: the SBOM is present only if every image in the index has one.
func TestEvidenceAbsentWhenOnlySomePlatformsHaveASBOM(t *testing.T) {
	l := buildLayout(t, []imgSpec{
		{sbom: []stmtSpec{spdx(1)}, prov: []stmtSpec{prov(true)}},
		{prov: []stmtSpec{prov(true)}},
	}, nil)
	ev := evidenceFor(t, l, l.indexDigest)
	require.Equal(t, StatusAbsent, ev.SBOM.Status)
	require.False(t, ev.SBOM.Known())
	require.Equal(t, StatusPresent, ev.Provenance.Status)
	require.Len(t, ev.Provenance.SubjectSHA256, 2)
}

func TestKnownIsTrueOnlyForPresent(t *testing.T) {
	for _, s := range []EvidenceStatus{StatusAbsent, StatusUnreadable, StatusMismatch, StatusUnavailable, ""} {
		require.False(t, EvidenceItem{Status: s}.Known(), string(s))
	}
	require.True(t, EvidenceItem{Status: StatusPresent}.Known())
}

func anns(d map[string]any) map[string]any { return d["annotations"].(map[string]any) }

func neverKnown(t *testing.T, ev Evidence, kind string) {
	t.Helper()
	it := map[string]EvidenceItem{"sbom": ev.SBOM, "prov": ev.Provenance}[kind]
	require.False(t, it.Known(), "%s must not be known: %+v", kind, it)
	require.NotContains(t, []EvidenceStatus{StatusPresent}, it.Status)
	require.Empty(t, it.SubjectSHA256)
	require.NotEmpty(t, it.Reason, "a refusal names why")
}

// Empty must never equal empty: an attestation manifest with no reference digest, an image descriptor with no digest
// and a statement subject with no sha256 all read "" and used to bind to each other.
func TestEvidenceEmptyDigestsNeverBind(t *testing.T) {
	cases := map[string]imgSpec{
		"no reference annotation, no image digest, no subject digest": {
			sbom:     []stmtSpec{{predicateType: spdxType, predicate: map[string]any{"a": 1}, mutate: func(st map[string]any) { st["subject"] = []any{map[string]any{"digest": map[string]any{}}} }}},
			imgEntry: func(d map[string]any) { d["digest"] = "" },
			attEntry: func(d map[string]any) { delete(anns(d), refDigKy) },
		},
		"reference annotation empty":          {sbom: []stmtSpec{spdx(1)}, attEntry: func(d map[string]any) { anns(d)[refDigKy] = "" }},
		"reference annotation not sha256":     {sbom: []stmtSpec{spdx(1)}, attEntry: func(d map[string]any) { anns(d)[refDigKy] = "sha512:" + strings.Repeat("a", 64) }},
		"reference annotation upper-case":     {sbom: []stmtSpec{spdx(1)}, attEntry: func(d map[string]any) { anns(d)[refDigKy] = "sha256:" + strings.Repeat("A", 64) }},
		"image descriptor digest short":       {sbom: []stmtSpec{spdx(1)}, imgEntry: func(d map[string]any) { d["digest"] = "sha256:abc" }},
		"attestation descriptor digest empty": {sbom: []stmtSpec{spdx(1)}, attEntry: func(d map[string]any) { d["digest"] = "" }},
		"subject digest map empty":            {sbom: []stmtSpec{{predicateType: spdxType, predicate: map[string]any{"a": 1}, mutate: func(st map[string]any) { st["subject"] = []any{map[string]any{"name": "_"}} }}}},
	}
	for name, im := range cases {
		t.Run(name, func(t *testing.T) {
			im.prov = []stmtSpec{prov(true)}
			l := buildLayout(t, []imgSpec{im}, nil)
			ev := evidenceFor(t, l, l.indexDigest)
			neverKnown(t, ev, "sbom")
		})
	}
}

func TestEvidenceRefusesAnInvalidBuiltDigest(t *testing.T) {
	l := buildLayout(t, []imgSpec{{sbom: []stmtSpec{spdx(1)}, prov: []stmtSpec{prov(true)}}}, nil)
	for _, d := range []string{"", "sha256:" + l.indexDigest, strings.ToUpper(l.indexDigest), l.indexDigest[:63]} {
		ev := evidenceFor(t, l, d)
		require.False(t, ev.SBOM.Known() || ev.Provenance.Known(), d)
	}
}

// A statement is in-toto only if it says so and carries a predicate object; predicateType plus subject is not enough.
func TestEvidenceRequiresAWellFormedStatement(t *testing.T) {
	del := func(k string) func(map[string]any) { return func(st map[string]any) { delete(st, k) } }
	set := func(k string, v any) func(map[string]any) { return func(st map[string]any) { st[k] = v } }
	cases := map[string]func(map[string]any){
		"missing _type":      del("_type"),
		"wrong _type":        set("_type", "https://example.com/Statement/v1"),
		"empty _type":        set("_type", ""),
		"missing predicate":  del("predicate"),
		"null predicate":     set("predicate", nil),
		"string predicate":   set("predicate", "x"),
		"array predicate":    set("predicate", []any{}),
		"missing subject":    del("subject"),
		"empty subject list": set("subject", []any{}),
		"subject [{}]":       set("subject", []any{map[string]any{}}),
		"one good one empty subject": func(st map[string]any) {
			st["subject"] = append(st["subject"].([]any), map[string]any{"digest": map[string]any{}})
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			s, p := spdx(1), prov(true)
			s.mutate, p.mutate = mut, mut
			l := buildLayout(t, []imgSpec{{sbom: []stmtSpec{s}, prov: []stmtSpec{p}}}, nil)
			ev := evidenceFor(t, l, l.indexDigest)
			neverKnown(t, ev, "sbom")
			neverKnown(t, ev, "prov")
		})
	}
}

// Both accepted in-toto Statement versions still read as present.
func TestEvidenceAcceptsInTotoStatementV1(t *testing.T) {
	for _, v := range []string{"https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1"} {
		s := spdx(1)
		s.mutate = func(st map[string]any) { st["_type"] = v }
		l := buildLayout(t, []imgSpec{{sbom: []stmtSpec{s}, prov: []stmtSpec{prov(true)}}}, nil)
		require.True(t, evidenceFor(t, l, l.indexDigest).SBOM.Known(), v)
	}
}

// The refusal must say "unreadable", not "mismatch": we could not read who the evidence is about, so we cannot call it
// someone else's. These pin the exact status of the two paths a blanket Known() check cannot tell apart.
func TestEvidenceUnreadableWhenSubjectsOrReferenceCannotBeRead(t *testing.T) {
	noSubjects := func(st map[string]any) { st["subject"] = []any{} }
	cases := map[string]imgSpec{
		"empty subject list":              {sbom: []stmtSpec{{predicateType: spdxType, predicate: map[string]any{"a": 1}, mutate: noSubjects}}},
		"reference annotation missing":    {sbom: []stmtSpec{spdx(1)}, attEntry: func(d map[string]any) { delete(anns(d), refDigKy) }},
		"reference annotation not sha256": {sbom: []stmtSpec{spdx(1)}, attEntry: func(d map[string]any) { anns(d)[refDigKy] = "sha512:" + strings.Repeat("a", 64) }},
	}
	for name, im := range cases {
		t.Run(name, func(t *testing.T) {
			im.prov = []stmtSpec{prov(true)}
			l := buildLayout(t, []imgSpec{im}, nil)
			ev := evidenceFor(t, l, l.indexDigest)
			require.Equal(t, StatusUnreadable, ev.SBOM.Status, ev.SBOM.Reason)
		})
	}
}
