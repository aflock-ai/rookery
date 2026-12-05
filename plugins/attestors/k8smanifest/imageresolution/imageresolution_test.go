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

package imageresolution

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/plugins/attestors/k8smanifest/internal/ociref"
	"github.com/invopop/jsonschema"
)

func digestOf(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// fakeRegistry is a registry: every blob is served at /v2/<repo>/manifests/<digest> of any repo, so a mirror
// (another host, the same bytes) resolves like the origin. A digest in lie is served other bytes.
type fakeRegistry struct {
	blobs map[string][]byte
	lie   map[string][]byte
	srv   *httptest.Server
}

func newRegistry(t *testing.T, blobs ...[]byte) *fakeRegistry {
	t.Helper()
	r := &fakeRegistry{blobs: map[string][]byte{}, lie: map[string][]byte{}}
	for _, b := range blobs {
		r.blobs[digestOf(b)] = b
	}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, d, ok := strings.Cut(req.URL.Path, "/manifests/")
		if !ok || !strings.HasPrefix(req.URL.Path, "/v2/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if b, ok := r.lie[d]; ok {
			_, _ = w.Write(b)
			return
		}
		b, ok := r.blobs[d]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *fakeRegistry) attestor() *Attestor {
	host := strings.TrimPrefix(r.srv.URL, "http://")
	return &Attestor{Registries: []string{"reg.example", "mirror.example"}, resolver: &ociref.Resolver{HTTPClient: r.srv.Client(),
		HostOverride: map[string]string{"reg.example": host, "mirror.example": host}}}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func manifest(t *testing.T, tag string) []byte {
	return mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digestOf([]byte(tag)), "size": 1}, "layers": []any{}})
}

func entry(d, os, arch, variant string) map[string]any {
	p := map[string]any{"os": os, "architecture": arch}
	if variant != "" {
		p["variant"] = variant
	}
	return map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": d, "size": 1, "platform": p}
}

// writeProducts writes files into a temp dir and returns it with their product records.
func writeProducts(t *testing.T, files map[string][]byte) (string, map[string]attestation.Product) {
	t.Helper()
	dir := t.TempDir()
	products := map[string]attestation.Product{}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
		products[name] = attestation.Product{Digest: cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: strings.TrimPrefix(digestOf(b), "sha256:")}}
	}
	return dir, products
}

func podList(t *testing.T, imageIDs ...string) []byte {
	statuses := make([]any, 0, len(imageIDs))
	for i, id := range imageIDs {
		statuses = append(statuses, map[string]any{"name": "c" + string(rune('a'+i)), "imageID": id, "state": map[string]any{"running": map[string]any{}}})
	}
	return mustJSON(t, map[string]any{"apiVersion": "v1", "kind": "PodList", "items": []any{map[string]any{
		"kind": "Pod", "metadata": map[string]any{"name": "p"}, "spec": map[string]any{"nodeName": "n1",
			"containers": []any{map[string]any{"name": "ca", "image": "reg.example/team/app:v1"}}},
		"status": map[string]any{"containerStatuses": statuses}}}})
}

func byKey(imgs []Image) map[string]Image {
	out := map[string]Image{}
	for _, i := range imgs {
		out[i.Repository+"@"+i.Digest] = i
	}
	return out
}

func TestResolvesEveryPinnedImage(t *testing.T) {
	amd, arm := manifest(t, "amd64"), manifest(t, "arm64")
	attest := mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digestOf([]byte("att")), "size": 1}, "layers": []any{}})
	index := mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
		"manifests": []any{entry(digestOf(amd), "linux", "amd64", ""), entry(digestOf(arm), "linux", "arm64", "v8"),
			entry(digestOf(attest), "unknown", "unknown", "")}})
	single := manifest(t, "single")
	chart := mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.cncf.helm.config.v1+json", "digest": digestOf([]byte("chart")), "size": 1},
		"layers": []any{map[string]any{"mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip", "digest": digestOf([]byte("tgz")), "size": 1}}})
	reg := newRegistry(t, amd, arm, attest, index, single, chart)
	lied := digestOf([]byte("what the tag pointed at"))
	reg.lie[lied] = single

	bare := "sha256:" + strings.Repeat("ab", 32)
	dir, products := writeProducts(t, map[string][]byte{
		"PodList.json": podList(t,
			"reg.example/team/app@"+digestOf(index),
			"docker-pullable://mirror.example/team/app@"+digestOf(index),
			"reg.example/team/single@"+digestOf(single),
			"reg.example/team/chart@"+digestOf(chart),
			"reg.example/team/lied@"+lied,
			"reg.example/team/gone@sha256:"+strings.Repeat("0", 64),
			bare,
			"reg.example/team/app:v1", // a tag names no fixed bytes
		),
		"deploy.yaml": []byte("apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d}\nspec:\n  template:\n    spec:\n      containers:\n" +
			"      - {name: x, image: \"reg.example/team/pinned:v2@" + digestOf(single) + "\"}\n" +
			"      - {name: y, image: \"reg.example/team/tagged:v2\"}\n"),
		"notes.txt": []byte("reg.example/team/ignored@" + digestOf(single)),
	})
	a := reg.attestor()
	pins, unread := a.collect(dir, products)
	if len(unread) != 0 {
		t.Fatalf("unread products %+v", unread)
	}
	got := byKey(a.resolveAll(context.Background(), pins, dockerConfig{}, time.Now().Add(time.Minute)))

	want := map[string]struct{ status, kind, reason string }{
		"reg.example/team/app@" + digestOf(index):                 {StatusResolved, KindIndex, ""},
		"mirror.example/team/app@" + digestOf(index):              {StatusResolved, KindIndex, ""},
		"reg.example/team/single@" + digestOf(single):             {StatusResolved, KindManifest, ""},
		"reg.example/team/pinned@" + digestOf(single):             {StatusResolved, KindManifest, ""},
		"reg.example/team/chart@" + digestOf(chart):               {StatusUnresolved, "", ReasonNotAnImage},
		"reg.example/team/lied@" + lied:                           {StatusUnresolved, "", ReasonDigestMismatch},
		"reg.example/team/gone@sha256:" + strings.Repeat("0", 64): {StatusUnresolved, "", ociref.ReasonNotFound},
		"@" + bare: {StatusUnresolved, "", ReasonNoRepository},
	}
	if len(got) != len(want) {
		t.Fatalf("recorded %d images, want %d: %+v", len(got), len(want), got)
	}
	for k, w := range want {
		g, ok := got[k]
		if !ok {
			t.Fatalf("%s not recorded", k)
		}
		if g.Status != w.status || g.Kind != w.kind || g.Reason != w.reason {
			t.Errorf("%s: got %s/%s/%s, want %s/%s/%s", k, g.Status, g.Kind, g.Reason, w.status, w.kind, w.reason)
		}
	}
	idx := got["reg.example/team/app@"+digestOf(index)]
	if len(idx.Manifests) != 3 || idx.Manifests[1].Digest != digestOf(arm) || idx.Manifests[1].Platform == nil ||
		!reflect.DeepEqual(*idx.Manifests[1].Platform, Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}) {
		t.Fatalf("index members %+v", idx.Manifests)
	}

	a.Images = a.resolveAll(context.Background(), pins, dockerConfig{}, time.Now().Add(time.Minute))
	subj := a.Subjects()
	for _, d := range []string{digestOf(index), digestOf(amd), digestOf(arm), digestOf(attest), digestOf(single)} {
		if _, ok := subj["imagemanifest:"+d]; !ok {
			t.Errorf("no subject for %s", d)
		}
	}
	if len(subj) != 5 {
		t.Errorf("%d subjects, want 5 (none for an unresolved digest): %v", len(subj), subj)
	}
}

func TestAProductChangedAfterMeasurementIsNotRead(t *testing.T) {
	single := manifest(t, "single")
	reg := newRegistry(t, single)
	dir, products := writeProducts(t, map[string][]byte{"PodList.json": podList(t, "reg.example/team/single@"+digestOf(single))})
	if err := os.WriteFile(filepath.Join(dir, "PodList.json"), podList(t, "reg.example/team/other@"+digestOf(single)), 0o600); err != nil {
		t.Fatal(err)
	}
	pins, unread := reg.attestor().collect(dir, products)
	if len(pins) != 0 || len(unread) != 1 || unread[0].Reason != UnreadChanged {
		t.Fatalf("read a product whose bytes are not the measured ones: %+v, unread %+v", pins, unread)
	}
}

// A product too large to read is named in the record, so it says it is incomplete instead of naming no images.
func TestAnOversizeProductIsRecordedUnread(t *testing.T) {
	big := make([]byte, maxProductSize+1)
	for i := range big {
		big[i] = ' '
	}
	dir, products := writeProducts(t, map[string][]byte{"PodList.json": big})
	pins, unread := (&Attestor{}).collect(dir, products)
	if len(pins) != 0 || len(unread) != 1 || unread[0].Path != "PodList.json" || unread[0].Reason != UnreadTooLarge {
		t.Fatalf("pins %+v, unread %+v", pins, unread)
	}
}

func TestPastTheDeadlineIsUnresolved(t *testing.T) {
	single := manifest(t, "single")
	reg := newRegistry(t, single)
	a := reg.attestor()
	pins := []pinned{}
	if p, ok := parsePinned("reg.example/team/single@" + digestOf(single)); ok {
		pins = append(pins, p)
	}
	got := a.resolveAll(context.Background(), pins, dockerConfig{}, time.Now().Add(-time.Second))
	if len(got) != 1 || got[0].Status != StatusUnresolved || got[0].Reason != ReasonDeadline {
		t.Fatalf("got %+v", got)
	}
}

func TestReadManifest(t *testing.T) {
	good := strings.Repeat("a", 64)
	tests := []struct {
		name, body, kind, reason string
	}{
		{"docker list", `{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json","manifests":[{"mediaType":"application/vnd.docker.distribution.manifest.v2+json","digest":"sha256:` + good + `","size":7}]}`, KindIndex, ""},
		{"an index member with only a digest", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"digest":"sha256:` + good + `"}]}`, "", ReasonMalformed},
		{"a config without a size", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + good + `"},"layers":[]}`, "", ReasonMalformed},
		{"uncompressed docker layers", `{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"sha256:` + good + `","size":1},"layers":[{"mediaType":"application/vnd.docker.image.rootfs.diff.tar","digest":"sha256:` + good + `","size":3}]}`, KindManifest, ""},
		{"docker manifest", `{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"sha256:` + good + `","size":1},"layers":[{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","digest":"sha256:` + good + `","size":5}]}`, KindManifest, ""},
		{"helm chart", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.cncf.helm.config.v1+json","digest":"sha256:` + good + `","size":1}}`, "", ReasonNotAnImage},
		{"artifact with the empty config", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"sha256:` + good + `","size":1}}`, "", ReasonNotAnImage},
		{"cosign signature", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + good + `","size":1},"layers":[{"mediaType":"application/vnd.dev.cosign.simplesigning.v1+json","digest":"sha256:` + good + `"}]}`, "", ReasonNotAnImage},
		{"an artifact type", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","artifactType":"application/spdx+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + good + `","size":1},"layers":[]}`, "", ReasonNotAnImage},
		{"gzip and zstd layers", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + good + `","size":1},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:` + good + `","size":10},{"mediaType":"application/vnd.oci.image.layer.v1.tar+zstd","digest":"sha256:` + good + `","size":0}]}`, KindManifest, ""},
		{"a layer without a digest", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + good + `","size":1},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":1}]}`, "", ReasonMalformed},
		{"a layer without a size", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + good + `","size":1},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:` + good + `"}]}`, "", ReasonMalformed},
		{"no layers array", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + good + `","size":1}}`, "", ReasonMalformed},
		{"an empty layers array", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + good + `","size":1},"layers":[]}`, KindManifest, ""},
		{"config null", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":null}`, "", ReasonMalformed},
		{"config without a digest", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json"}}`, "", ReasonMalformed},
		{"no media type", `{"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + good + `","size":1},"layers":[]}`, "", ReasonNoMediaType},
		{"schema 1", `{"schemaVersion":1,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + good + `","size":1}}`, "", ReasonNotAnImage},
		{"an artifact index", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","artifactType":"application/vnd.example.sbom","manifests":[{"digest":"sha256:` + good + `"}]}`, "", ReasonNotAnImage},
		{"a buildkit cache index", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:` + good + `","size":10},{"mediaType":"application/vnd.buildkit.cacheconfig.v0","digest":"sha256:` + good + `","size":3}]}`, "", ReasonNotAnImage},
		{"an index of an index", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"sha256:` + good + `","size":10}]}`, KindIndex, ""},
		{"index without manifests", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json"}`, "", ReasonMalformed},
		{"index member not sha256", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"digest":"sha256:AB"}]}`, "", ReasonMalformed},
		{"manifest without config", `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`, "", ReasonMalformed},
		{"not json", `<html>`, "", ReasonNotAnImage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kind, _, _, reason := readManifest([]byte(tt.body))
			if kind != tt.kind || reason != tt.reason {
				t.Fatalf("got %q/%q, want %q/%q", kind, reason, tt.kind, tt.reason)
			}
		})
	}
}

// Go's decoder matches JSON keys case-insensitively and keeps the last duplicate, while an OCI reader matches them
// exactly. A body whose keys a case-sensitive reader would read differently (a second "Manifests" after
// "manifests", a lone "Digest", a repeated key, at any depth) is malformed, never recorded with members the OCI
// "manifests" array does not hold.
func TestReadManifestKeysAreCaseExact(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	member := func(d string) string {
		return `{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` + d + `","size":1}`
	}
	head := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json",`
	tests := map[string]string{
		"a second Manifests":   head + `"manifests":[` + member(a) + `],"Manifests":[` + member(b) + `]}`,
		"a lone Manifests":     head + `"Manifests":[` + member(b) + `]}`,
		"a repeated manifests": head + `"manifests":[` + member(a) + `],"manifests":[` + member(b) + `]}`,
		"a nested Digest":      head + `"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` + a + `","Digest":"sha256:` + b + `","size":1}]}`,
		// encoding/json folds U+017F (long s) to s and U+212A (Kelvin) to k; ToLower does not.
		"a long-s manifeſts":     head + `"manifests":[` + member(a) + `],"manifeſts":[` + member(b) + `]}`,
		"a platform OS override": head + `"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` + a + `","size":1,"platform":{"os":"linux","architecture":"amd64","OS":"windows"}}]}`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			if kind, _, members, reason := readManifest([]byte(body)); reason != ReasonMalformed {
				t.Fatalf("got %q/%q with members %+v, want %q", kind, reason, members, ReasonMalformed)
			}
		})
	}
	// Annotations are free-form: keys that differ only by case there are the publisher's, not a field.
	ok := head + `"manifests":[` + member(a) + `],"annotations":{"org.example":"x","ORG.EXAMPLE":"y"}}`
	if kind, _, _, reason := readManifest([]byte(ok)); kind != KindIndex || reason != "" {
		t.Fatalf("annotations with case-distinct keys: got %q/%q", kind, reason)
	}
}

// The registry option records only the canonical host: a value carrying a login, a query or a fragment is refused,
// never copied into the signed predicate, and a URL is reduced to its host.
func TestTheRegistryOptionRecordsOnlyAHost(t *testing.T) {
	a := New()
	if err := a.addRegistries([]string{"https://reg.example/v2/", "Mirror.Example:5000", "docker.io"}); err != nil {
		t.Fatalf("plain hosts refused: %v", err)
	}
	if want := []string{"reg.example", "mirror.example:5000", ociref.DefaultRegistry}; !slices.Equal(a.Registries, want) {
		t.Fatalf("registries %v, want %v", a.Registries, want)
	}
	for _, bad := range []string{"https://user:s3cret@reg.example", "user@reg.example", "https://reg.example/?token=s3cret", "reg.example#s3cret", "", "  ", "https://"} {
		b := New()
		if err := b.addRegistries([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
		for _, r := range b.Registries {
			if strings.Contains(r, "s3cret") {
				t.Errorf("%q recorded %q", bad, r)
			}
		}
	}
}

// An index entry's platform is recorded whole: two Windows entries that share os, architecture and os.version and
// differ only by os.features stay distinguishable, so a reader can still pick the one the node can run.
func TestAnIndexEntryKeepsItsOSFeatures(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	body := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` +
		`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` + a + `","size":1,"platform":{"os":"windows","architecture":"amd64","os.version":"10.0.17763.1","os.features":["win32k"]}},` +
		`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` + b + `","size":1,"platform":{"os":"windows","architecture":"amd64","os.version":"10.0.17763.1"}}]}`
	kind, _, members, reason := readManifest([]byte(body))
	if kind != KindIndex || reason != "" || len(members) != 2 {
		t.Fatalf("got %q/%q with %d members", kind, reason, len(members))
	}
	if p := members[0].Platform; p == nil || !slices.Equal(p.OSFeatures, []string{"win32k"}) {
		t.Fatalf("first entry's platform %+v, want os.features [win32k]", p)
	}
	if p := members[1].Platform; p == nil || len(p.OSFeatures) != 0 {
		t.Fatalf("second entry's platform %+v, want no os.features", p)
	}
	out, err := json.Marshal(members[0])
	if err != nil || !strings.Contains(string(out), `"os.features":["win32k"]`) {
		t.Fatalf("the signed member %s does not carry os.features (%v)", out, err)
	}
}

func TestParsePinned(t *testing.T) {
	d := "sha256:" + strings.Repeat("c", 64)
	tests := []struct {
		in, repo, digest string
		ok               bool
	}{
		{"reg.example/a/b@" + d, "reg.example/a/b", d, true},
		{"reg.example/a/b:v1@" + d, "reg.example/a/b", d, true},
		{"docker-pullable://nginx@" + d, "registry-1.docker.io/library/nginx", d, true},
		{"docker://" + d, "", d, true},
		{strings.ToUpper(d[:7]) + d[7:], "", d, true},
		{"reg.example/a/b:v1", "", "", false},
		{"not an image", "", "", false},
		{"reg.example/a/b@sha512:" + strings.Repeat("d", 128), "reg.example/a/b", "sha512:" + strings.Repeat("d", 128), true},
	}
	for _, tt := range tests {
		p, ok := parsePinned(tt.in)
		if ok != tt.ok || p.repository != tt.repo || p.digest != tt.digest {
			t.Errorf("%s: got %q %q %v", tt.in, p.repository, p.digest, ok)
		}
	}
}

// A typed list may carry kind on the list only; its items are of the list's kind.
// A List that bundles typed lists (kubectl get pods,deployments -o json can, and so can a hand-built capture) is
// expanded all the way down: the Pod status pins of a nested PodList are collected, never silently dropped.
func TestANestedListIsExpanded(t *testing.T) {
	d := "sha256:" + strings.Repeat("e", 64)
	pod := map[string]any{
		"spec":   map[string]any{"containers": []any{map[string]any{"name": "a", "image": "reg.example/a:v1"}}},
		"status": map[string]any{"containerStatuses": []any{map[string]any{"name": "a", "imageID": "reg.example/a@" + d}}},
	}
	doc := map[string]any{"kind": "List", "items": []any{
		map[string]any{"kind": "PodList", "items": []any{pod}},
		map[string]any{"kind": "DeploymentList", "items": []any{}},
	}}
	got := make([]string, 0, 1)
	for _, o := range objectsOf(doc) {
		got = append(got, imagesOf(o.kind, o.obj)...)
	}
	if len(got) != 1 || got[0] != "reg.example/a@"+d {
		t.Fatalf("pins %v, want the nested Pod's imageID", got)
	}
}

func TestATypedListsItemsTakeItsKind(t *testing.T) {
	d := "sha256:" + strings.Repeat("e", 64)
	doc := map[string]any{"kind": "PodList", "items": []any{map[string]any{
		"spec":   map[string]any{"containers": []any{map[string]any{"name": "a", "image": "reg.example/a:v1"}}},
		"status": map[string]any{"containerStatuses": []any{map[string]any{"name": "a", "imageID": "reg.example/a@" + d}}},
	}}}
	objs := objectsOf(doc)
	if len(objs) != 1 {
		t.Fatalf("objects %v", objs)
	}
	got := imagesOf(objs[0].kind, objs[0].obj)
	if len(got) != 1 || got[0] != "reg.example/a@"+d {
		t.Fatalf("got %v", got)
	}
}

// Image names come from the cluster. A host the runner is not set up to pull from is never contacted: a workload
// could otherwise point the runner at any endpoint it can reach and read the answer from the signed record.
func TestOnlyAllowedRegistriesAreContacted(t *testing.T) {
	single := manifest(t, "single")
	reg := newRegistry(t, single)
	var asked []string
	inner := reg.srv.Config.Handler
	reg.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		asked = append(asked, req.URL.Path)
		inner.ServeHTTP(w, req)
	})
	a := reg.attestor()
	a.Registries = nil
	host := strings.TrimPrefix(reg.srv.URL, "http://")
	a.resolver.HostOverride = map[string]string{"169.254.169.254": host, "reg.example": host, "cfg.example": host}
	pins := make([]pinned, 0, 3)
	for _, ref := range []string{"169.254.169.254/latest@" + digestOf(single), "reg.example/a@" + digestOf(single), "cfg.example/a@" + digestOf(single)} {
		p, _ := parsePinned(ref)
		pins = append(pins, p)
	}
	cfg := dockerConfig{
		Auths: map[string]dockerAuth{"cfg.example": {Username: "u", Password: "p"}},
	}
	got := byKey(a.resolveAll(context.Background(), pins, cfg, time.Now().Add(time.Minute)))
	for _, p := range pins {
		if k := p.key(); got[k].Reason != ReasonRegistryNotAllowed {
			t.Errorf("%s: %+v, want %s: only a host the step names is allowed, never one the Docker config names", k, got[k], ReasonRegistryNotAllowed)
		}
	}
	if len(asked) != 0 {
		t.Errorf("contacted the registry %d times (%v) with no host named", len(asked), asked)
	}
	a.Registries = []string{"reg.example", "cfg.example"}
	got = byKey(a.resolveAll(context.Background(), pins, cfg, time.Now().Add(time.Minute)))
	if got["169.254.169.254/latest@"+digestOf(single)].Reason != ReasonRegistryNotAllowed {
		t.Error("a host the step did not name was allowed")
	}
	for _, k := range []string{"reg.example/a@" + digestOf(single), "cfg.example/a@" + digestOf(single)} {
		if got[k].Status != StatusResolved {
			t.Errorf("a host the step names was not resolved: %+v", got[k])
		}
	}
	urlKey := dockerConfig{Auths: map[string]dockerAuth{"https://cfg.example/v1/": {Username: "u", Password: "p"}}}
	if c := urlKey.credential("cfg.example"); c == nil || c.Username != "u" {
		t.Errorf("a login stored under the host's URL key is not used for it: %+v", c)
	}
	if registryAllowed("ghcr.io", nil) {
		t.Error("a public registry no step named is allowed")
	}
	if !registryAllowed(ociref.DefaultRegistry, []string{"docker.io"}) || !registryAllowed(ociref.DefaultRegistry, []string{"https://index.docker.io/v1/"}) {
		t.Error("Docker Hub, named as docker.io or by its config key, is not allowed")
	}
}

// A product that fails to decode part way is named in the record, so the pins
// after the error are known to be missing instead of silently absent.
func TestAnUndecodableProductIsRecordedUnread(t *testing.T) {
	d := "sha256:" + strings.Repeat("b", 64)
	yamlDoc := []byte("apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: a\n    image: reg.example/team/a@" + d + "\n---\nkind: [unclosed\n---\napiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: b\n    image: reg.example/team/b@" + d + "\n")
	dir, products := writeProducts(t, map[string][]byte{"pods.yaml": yamlDoc, "PodList.json": []byte(`{"kind":"PodList","items":[`)})
	pins, unread := (&Attestor{}).collect(dir, products)
	got := map[string]string{}
	for _, u := range unread {
		got[u.Path] = u.Reason
	}
	if got["pods.yaml"] != UnreadUndecodable || got["PodList.json"] != UnreadUndecodable || len(got) != 2 {
		t.Fatalf("unread %+v, want both products undecodable", unread)
	}
	if len(pins) != 1 || pins[0].repository != "reg.example/team/a" {
		t.Fatalf("pins %+v, want the one decoded before the error", pins)
	}
}

// A second Attest on the same instance never keeps the previous run's images.
func TestAttestWithNoPinsClearsImages(t *testing.T) {
	a := &Attestor{Images: []Image{{Repository: "r", Digest: "sha256:" + strings.Repeat("c", 64), Status: StatusResolved}}}
	ctx, err := attestation.NewContext("test", []attestation.Attestor{}, attestation.WithWorkingDir(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Attest(ctx); err != nil {
		t.Fatal(err)
	}
	if len(a.Images) != 0 || len(a.Subjects()) != 0 {
		t.Fatalf("stale images %+v", a.Images)
	}
}

// Logins come from the config file only: no credential helper is ever run,
// whatever credHelpers or credsStore names and whatever PATH holds, so a helper
// the change under test put on PATH never sees a login (#25051).
func TestDockerConfigLoginsRunNoHelper(t *testing.T) {
	bin := t.TempDir()
	ran := filepath.Join(t.TempDir(), "ran")
	helper := "#!/bin/sh\ntouch " + ran + "\necho '{\"Username\":\"h\",\"Secret\":\"s\"}'\n"
	for _, n := range []string{"docker-credential-fake", "docker-credential-store"} {
		if err := os.WriteFile(filepath.Join(bin, n), []byte(helper), 0o700); err != nil { //nolint:gosec // a test helper must be executable
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	dir := t.TempDir()
	conf := `{"credsStore":"store","credHelpers":{"helped.example":"fake"},"auths":{
		"123.dkr.ecr.us-east-1.amazonaws.com":{"auth":"` + base64.StdEncoding.EncodeToString([]byte("AWS:tok")) + `"},
		"https://index.docker.io/v1/":{"username":"u","password":"p"},
		"acr.example":{"identitytoken":"idtok"},
		"marker.example":{}}}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := loadDockerConfig(dockerConfigPath(func(k string) string {
		if k == "DOCKER_CONFIG" {
			return dir
		}
		return ""
	}))
	tests := []struct {
		host string
		want *ociref.Credential
	}{
		{"123.dkr.ecr.us-east-1.amazonaws.com", &ociref.Credential{Username: "AWS", Secret: "tok"}},
		{ociref.DefaultRegistry, &ociref.Credential{Username: "u", Secret: "p"}},
		{"acr.example", &ociref.Credential{IdentityToken: "idtok"}},
		{"helped.example", nil},
		{"marker.example", nil},
		{"anon.example", nil},
	}
	for _, tt := range tests {
		got := cfg.credential(tt.host)
		if (got == nil) != (tt.want == nil) || (got != nil && *got != *tt.want) {
			t.Errorf("%s: got %+v, want %+v", tt.host, got, tt.want)
		}
	}
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("a credential helper was run")
	}
}

// A config that does not decode is no logins: a partly decoded one could hold
// a login the file never meant for that host.
func TestAConfigThatDoesNotDecodeIsNoLogins(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"auths":{"ok.example":{"username":"u","password":"p"},"a.example":7}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if c := loadDockerConfig(filepath.Join(dir, "config.json")).credential("ok.example"); c != nil {
		t.Fatalf("a malformed config gave a login: %+v", c)
	}
}

// producer is a product attestor stand-in: it reports fixed products.
type producer struct {
	products map[string]attestation.Product
}

func (producer) Name() string                                 { return "product" }
func (producer) Type() string                                 { return "product" }
func (producer) RunType() attestation.RunType                 { return attestation.ProductRunType }
func (p producer) Schema() *jsonschema.Schema                 { return jsonschema.Reflect(&p) }
func (producer) Attest(*attestation.AttestationContext) error { return nil }
func (p producer) Products() map[string]attestation.Product   { return p.products }

// Through the attestation context, as cilock runs it: a captured PodList's
// pinned index and manifest are resolved, the predicate names the index's
// members, and the subjects name every resolved digest.
func TestAttestResolvesTheCapturesPins(t *testing.T) {
	amd, arm := manifest(t, "amd"), manifest(t, "arm")
	index := mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
		"manifests": []any{entry(digestOf(amd), "linux", "amd64", ""), entry(digestOf(arm), "linux", "arm64", "v8")}})
	single := manifest(t, "single")
	reg := newRegistry(t, index, amd, arm, single)
	dir, products := writeProducts(t, map[string][]byte{"PodList.json": podList(t,
		"reg.example/team/app@"+digestOf(index), "docker-pullable://reg.example/team/one@"+digestOf(single))})
	a := reg.attestor()
	ctx, err := attestation.NewContext("cluster-state", []attestation.Attestor{producer{products}, a}, attestation.WithWorkingDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	if err := ctx.RunAttestors(); err != nil {
		t.Fatal(err)
	}
	got := byKey(a.Images)
	if idx := got["reg.example/team/app@"+digestOf(index)]; idx.Status != StatusResolved || idx.Kind != KindIndex || len(idx.Manifests) != 2 {
		t.Fatalf("index %+v", idx)
	}
	if one := got["reg.example/team/one@"+digestOf(single)]; one.Status != StatusResolved || one.Kind != KindManifest {
		t.Fatalf("manifest %+v", one)
	}
	subj := a.Subjects()
	for _, d := range []string{digestOf(index), digestOf(amd), digestOf(arm), digestOf(single)} {
		if _, ok := subj["imagemanifest:"+d]; !ok {
			t.Errorf("no subject for %s", d)
		}
	}
	if len(a.UnreadProducts) != 0 {
		t.Errorf("unread %+v", a.UnreadProducts)
	}
}

// The logins and allowed hosts are the Docker config as it stood when cilock
// started: a wrapped build that writes a host into DOCKER_CONFIG's file
// authorizes nothing, because the attestor never reads the file again.
func TestADockerConfigWrittenDuringTheRunAuthorizesNothing(t *testing.T) {
	single := manifest(t, "single")
	reg := newRegistry(t, single)
	dir := t.TempDir()
	t.Setenv("DOCKER_CONFIG", dir)
	a := reg.attestor()
	a.Registries = nil
	a.resolver.HostOverride["late.example"] = a.resolver.HostOverride["reg.example"]
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"auths":{"late.example":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pDir, products := writeProducts(t, map[string][]byte{"PodList.json": podList(t, "late.example/a@"+digestOf(single))})
	ctx, err := attestation.NewContext("cluster-state", []attestation.Attestor{producer{products}, a}, attestation.WithWorkingDir(pDir))
	if err != nil {
		t.Fatal(err)
	}
	if err := ctx.RunAttestors(); err != nil {
		t.Fatal(err)
	}
	if len(a.Images) != 1 || a.Images[0].Reason != ReasonRegistryNotAllowed {
		t.Fatalf("images %+v: a host the run wrote into the Docker config was contacted", a.Images)
	}
}

// The detector attaches the attestor to a cluster capture: a traced run that
// observed `kubectl get` and produced a JSON product. A run that wrote JSON
// without reading the cluster, or read it with no product, does not attach it.
func TestDetectorAttachesToAClusterCapture(t *testing.T) {
	reg := detection.NewRegistry()
	reg.Register(Name, detectorYAML)
	pre := detection.PlanResult{}
	kubectl := []detection.ExecEvent{{Argv: []string{"kubectl", "get", "pods", "-A", "-o", "json"}}}
	podList := map[string]detection.ProductRef{"PodList.json": {Path: "PodList.json"}}
	for _, tc := range []struct {
		name     string
		trace    []detection.ExecEvent
		products map[string]detection.ProductRef
		want     bool
	}{
		{"kubectl get with a product", kubectl, podList, true},
		{"a product without kubectl", []detection.ExecEvent{{Argv: []string{"cp", "a.json", "PodList.json"}}}, podList, false},
		{"kubectl get without a product", kubectl, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := detection.RunPostPlanWith(reg, detection.PostPlan{Pre: &pre, ExecTrace: tc.trace, TraceMode: detection.TraceLight, Products: tc.products})
			fired := false
			for _, f := range res.Fire {
				fired = fired || f.Attestor == Name
			}
			if fired != tc.want {
				t.Fatalf("fired = %v, want %v (fire %+v skip %+v)", fired, tc.want, res.Fire, res.Skip)
			}
		})
	}
}
