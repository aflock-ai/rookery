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

package oci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// layerEntry is one entry of a test layer: a file with content, or a
// whiteout ("" content and a .wh. name).
type layerEntry struct{ name, content string }

func layerTar(t *testing.T, gz bool, entries ...layerEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o755, Size: int64(len(e.content)), Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte(e.content))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	if !gz {
		return buf.Bytes()
	}
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	_, err := zw.Write(buf.Bytes())
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	return z.Bytes()
}

func blobDigest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// outerTar writes the image tarball's entries in the order given.
func outerTar(t *testing.T, entries [][2]string) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: e[0], Mode: 0o644, Size: int64(len(e[1])), Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte(e[1]))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	p := filepath.Join(t.TempDir(), "image.tar")
	require.NoError(t, os.WriteFile(p, buf.Bytes(), 0o600))
	return p
}

// ociLayout is an OCI image layout tarball holding one image of the given
// layers, bottom first. mutate may change a layer blob after its digest is
// recorded (tampering) or drop it.
func ociLayout(t *testing.T, layers [][]byte, mutate func(i int, b []byte) []byte) (string, string) {
	t.Helper()
	descs := make([]map[string]any, 0, len(layers))
	blobs := make([][2]string, 0, len(layers))
	for i, l := range layers {
		d := blobDigest(l)
		descs = append(descs, map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:" + d, "size": len(l)})
		if mutate != nil {
			l = mutate(i, l)
		}
		if l != nil {
			blobs = append(blobs, [2]string{"blobs/sha256/" + d, string(l)})
		}
	}
	manifest, err := json.Marshal(map[string]any{"schemaVersion": 2, "layers": descs})
	require.NoError(t, err)
	md := blobDigest(manifest)
	index, err := json.Marshal(map[string]any{"schemaVersion": 2, "manifests": []any{
		map[string]any{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + md}}})
	require.NoError(t, err)
	entries := append([][2]string{{"oci-layout", `{"imageLayoutVersion":"1.0.0"}`}, {"index.json", string(index)},
		{"blobs/sha256/" + md, string(manifest)}}, blobs...)
	return outerTar(t, entries), md
}

func keepAll(string, []byte) bool { return true }

func names(fs imageFS) []string {
	out := make([]string, 0, len(fs.Files))
	for n := range fs.Files {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func TestReadImageFSOCILayoutAppliesWhiteouts(t *testing.T) {
	base := layerTar(t, true,
		layerEntry{"var/lib/dpkg/status", "Package: openssl\n"},
		layerEntry{"usr/lib/libssl.so.3", "\x7fELF old"},
		layerEntry{"opt/app/a.txt", "a"}, layerEntry{"opt/app/b.txt", "b"})
	top := layerTar(t, false,
		layerEntry{"usr/lib/.wh.libssl.so.3", ""},
		layerEntry{"opt/app/.wh..wh..opq", ""},
		layerEntry{"opt/app/c.txt", "c"},
		layerEntry{"./var/lib/dpkg/status", "Package: base-files\n"})
	p, md := ociLayout(t, [][]byte{base, top}, nil)
	images, err := readImageFS(p, keepAll)
	require.NoError(t, err)
	require.Len(t, images, 1)
	fs := images[0]
	require.Equal(t, md, fs.ManifestDigest)
	require.Empty(t, fs.Unread)
	// The whiteout deleted the library, the opaque directory cleared a.txt and
	// b.txt, and the later status file replaced the earlier one.
	require.Equal(t, []string{"opt/app/c.txt", "var/lib/dpkg/status"}, names(fs))
	require.Equal(t, "Package: base-files\n", string(fs.Files["var/lib/dpkg/status"].data))
}

// dockerArchive is a docker-archive tarball of one image: its config is named
// by its sha256 and lists each layer's own uncompressed digest as its diff_id,
// unless mutateConfig changes the config or its entry name.
func dockerArchive(t *testing.T, layers [][]byte, mutateConfig func(cfg map[string]any, name string) (map[string]any, string)) (string, string) {
	t.Helper()
	diffs := make([]string, 0, len(layers))
	lnames := make([]string, 0, len(layers))
	entries := [][2]string{}
	for i, l := range layers {
		raw := l
		if bytes.HasPrefix(l, []byte{0x1f, 0x8b}) {
			zr, err := gzip.NewReader(bytes.NewReader(l))
			require.NoError(t, err)
			raw, err = io.ReadAll(zr)
			require.NoError(t, err)
		}
		diffs = append(diffs, "sha256:"+blobDigest(raw))
		n := fmt.Sprintf("l%d/layer.tar", i)
		lnames = append(lnames, n)
		entries = append(entries, [2]string{n, string(l)})
	}
	cfg := map[string]any{"rootfs": map[string]any{"type": "layers", "diff_ids": diffs}}
	cfgName := ""
	if mutateConfig != nil {
		cfg, cfgName = mutateConfig(cfg, cfgName)
	}
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	id := blobDigest(raw)
	if cfgName == "" {
		cfgName = id + ".json"
	}
	m, err := json.Marshal([]map[string]any{{"Config": cfgName, "Layers": lnames}})
	require.NoError(t, err)
	entries = append([][2]string{{"manifest.json", string(m)}, {cfgName, string(raw)}}, entries...)
	return outerTar(t, entries), id
}

// TestReadImageFSDockerArchiveConfigNamedWithItsAlgorithm: crane pull
// --format=tarball names the config entry "sha256:<hex>", the image ID as
// docker spells it. It is read when the hex is the config's own sha256, and
// refused when it is not, whatever the prefix.
func TestReadImageFSDockerArchiveConfigNamedWithItsAlgorithm(t *testing.T) {
	l := layerTar(t, false, layerEntry{"etc/os-release", "ID=debian\n"})
	cfg, err := json.Marshal(map[string]any{"rootfs": map[string]any{"type": "layers", "diff_ids": []string{"sha256:" + blobDigest(l)}}})
	require.NoError(t, err)
	id := blobDigest(cfg)
	archive := func(cfgName string) string {
		m, err := json.Marshal([]map[string]any{{"Config": cfgName, "Layers": []string{"l0.tar"}}})
		require.NoError(t, err)
		return outerTar(t, [][2]string{{"manifest.json", string(m)}, {cfgName, string(cfg)}, {"l0.tar", string(l)}})
	}
	images, err := readImageFS(archive("sha256:"+id), keepAll)
	require.NoError(t, err)
	require.Len(t, images, 1)
	require.Equal(t, id, images[0].ImageID)

	other := blobDigest([]byte("another config"))
	for _, name := range []string{"sha256:" + other, "sha512:" + id, "sha256:sha256:" + id} {
		_, err = readImageFS(archive(name), keepAll)
		require.ErrorContains(t, err, "is not named by its own sha256", name)
	}
}

func TestReadImageFSDockerArchive(t *testing.T) {
	l := layerTar(t, false, layerEntry{"etc/os-release", "ID=debian\n"})
	p, id := dockerArchive(t, [][]byte{l}, nil)
	images, err := readImageFS(p, keepAll)
	require.NoError(t, err)
	require.Len(t, images, 1)
	require.Equal(t, id, images[0].ImageID)
	require.Empty(t, images[0].Unread)
	require.Equal(t, []string{"etc/os-release"}, names(images[0]))
}

// TestReadImageFSNoDockerArchiveIdentityIsUnboundToItsContents: every way the
// reported ImageID can fail to be the identity of the files read is refused or
// names the layer unread, never accepted silently.
func TestReadImageFSNoDockerArchiveIdentityIsUnboundToItsContents(t *testing.T) {
	l := layerTar(t, true, layerEntry{"etc/os-release", "ID=debian\n"})
	evil := layerTar(t, true, layerEntry{"etc/os-release", "ID=evil\n"})
	refused := map[string]func(map[string]any, string) (map[string]any, string){
		"config not named by its digest": func(c map[string]any, _ string) (map[string]any, string) { return c, "abc.json" },
		"no rootfs":                      func(map[string]any, string) (map[string]any, string) { return map[string]any{}, "" },
		"too few diff_ids": func(c map[string]any, n string) (map[string]any, string) {
			c["rootfs"] = map[string]any{"diff_ids": []string{}}
			return c, n
		},
		"diff_id not sha256": func(c map[string]any, n string) (map[string]any, string) {
			c["rootfs"] = map[string]any{"diff_ids": []string{"md5:00"}}
			return c, n
		},
	}
	for name, mutate := range refused {
		t.Run(name, func(t *testing.T) {
			p, _ := dockerArchive(t, [][]byte{l}, mutate)
			_, err := readImageFS(p, keepAll)
			require.Error(t, err)
		})
	}
	t.Run("a layer swapped for another valid tar is unread", func(t *testing.T) {
		p, _ := dockerArchive(t, [][]byte{l}, nil)
		images, err := readImageFS(swapLayer(t, p, evil), keepAll)
		require.NoError(t, err)
		require.Len(t, images[0].Unread, 1)
		require.Contains(t, images[0].Unread[0], "diff_id")
		require.Empty(t, images[0].Files)
	})
}

// swapLayer rewrites the docker archive at p with l0/layer.tar replaced by b.
func swapLayer(t *testing.T, p string, b []byte) string {
	t.Helper()
	f, err := os.Open(p)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	entries := [][2]string{}
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		c, err := io.ReadAll(tr)
		require.NoError(t, err)
		if h.Name == "l0/layer.tar" {
			c = b
		}
		entries = append(entries, [2]string{h.Name, string(c)})
	}
	return outerTar(t, entries)
}

// TestReadImageFSNoNonManifestBlobIsAnImage: every referenced blob that is
// not an image manifest or an index is refused, not read as an empty image;
// an image with an empty layer list is the one legitimate empty filesystem.
func TestReadImageFSNoNonManifestBlobIsAnImage(t *testing.T) {
	for name, blob := range map[string]string{
		"null":               `null`,
		"empty object":       `{}`,
		"a config":           `{"architecture":"amd64","rootfs":{"diff_ids":[]}}`,
		"empty nested index": `{"manifests":[]}`,
		"an array":           `[]`,
	} {
		t.Run(name, func(t *testing.T) {
			md := blobDigest([]byte(blob))
			index, err := json.Marshal(map[string]any{"manifests": []any{map[string]any{"digest": "sha256:" + md}}})
			require.NoError(t, err)
			p := outerTar(t, [][2]string{{"index.json", string(index)}, {"blobs/sha256/" + md, blob}})
			_, err = readImageFS(p, keepAll)
			require.Error(t, err)
		})
	}
	t.Run("an empty layer list is a valid empty image", func(t *testing.T) {
		p, _ := ociLayout(t, nil, nil)
		images, err := readImageFS(p, keepAll)
		require.NoError(t, err)
		require.Len(t, images, 1)
		require.Empty(t, images[0].Files)
		require.Empty(t, images[0].Unread)
	})
}

// TestReadImageFSRefusesWhatItCannotRead: every way a layer can be missing,
// altered or unreadable names that layer; nothing is silently skipped.
func TestReadImageFSRefusesWhatItCannotRead(t *testing.T) {
	good := layerTar(t, true, layerEntry{"bin/app", "\x7fELF app"})
	second := layerTar(t, true, layerEntry{"etc/os-release", "ID=alpine\n"})
	cases := map[string]func(i int, b []byte) []byte{
		"truncated": func(i int, b []byte) []byte {
			if i == 1 {
				return b[:len(b)/2]
			}
			return b
		},
		"tampered": func(i int, b []byte) []byte {
			if i == 1 {
				return layerTar(t, true, layerEntry{"etc/os-release", "ID=evil\n"})
			}
			return b
		},
		"missing": func(i int, b []byte) []byte {
			if i == 1 {
				return nil
			}
			return b
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p, _ := ociLayout(t, [][]byte{good, second}, mutate)
			images, err := readImageFS(p, keepAll)
			require.NoError(t, err)
			require.Len(t, images[0].Unread, 1, "layer 1 must be named unread")
			require.Contains(t, images[0].Unread[0], "layer 1")
			require.Contains(t, images[0].Files, "bin/app", "the readable layer is still read")
		})
	}
}

// TestReadImageFSFilteredReplacementRemoves: a kept file a higher layer, or a
// later entry of the same layer, overwrites with one the caller filters out
// (an ELF replaced by a script, or by a symlink) is gone from the final
// filesystem.
func TestReadImageFSFilteredReplacementRemoves(t *testing.T) {
	keepELF := func(_ string, head []byte) bool { return bytes.HasPrefix(head, []byte("\x7fELF")) }
	base := layerTar(t, true, layerEntry{"bin/a", "\x7fELF a"}, layerEntry{"bin/b", "\x7fELF b"}, layerEntry{"bin/c", "\x7fELF c"})
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range []layerEntry{{"bin/a", "#!/bin/sh\n"}, {"bin/c", "\x7fELF c2"}, {"bin/c", "#!/bin/sh\n"}} {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o755, Size: int64(len(e.content)), Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte(e.content))
		require.NoError(t, err)
	}
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "bin/b", Typeflag: tar.TypeSymlink, Linkname: "/usr/bin/true"}))
	require.NoError(t, tw.Close())
	p, _ := ociLayout(t, [][]byte{base, buf.Bytes()}, nil)
	images, err := readImageFS(p, keepELF)
	require.NoError(t, err)
	require.Empty(t, names(images[0]), "every lower ELF was replaced by something the filter drops")
}

// TestReadImageFSBoundsMetadataAndIndexes: many small entries, deep index
// nesting and repeated references are refused or read once, never expanded.
func TestReadImageFSBoundsMetadataAndIndexes(t *testing.T) {
	prev := maxSmallTotal
	maxSmallTotal = 1024
	t.Cleanup(func() { maxSmallTotal = prev })
	many := make([][2]string, 0, 20)
	for i := range 20 {
		many = append(many, [2]string{fmt.Sprintf("junk/%d", i), strings.Repeat("x", 100)})
	}
	_, err := readImageFS(outerTar(t, many), keepAll)
	require.ErrorContains(t, err, "small enough to be metadata")
	maxSmallTotal = prev

	l := layerTar(t, false, layerEntry{"etc/os-release", "ID=alpine\n"})
	manifest, _ := json.Marshal(map[string]any{"layers": []any{map[string]any{"digest": "sha256:" + blobDigest(l)}}})
	desc := func(b []byte) map[string]any { return map[string]any{"digest": "sha256:" + blobDigest(b)} }
	entries := make([][2]string, 0, 4)
	entries = append(entries, [2]string{"blobs/sha256/" + blobDigest(manifest), string(manifest)}, [2]string{"blobs/sha256/" + blobDigest(l), string(l)})
	// An index naming the same manifest twice describes one image.
	inner, _ := json.Marshal(map[string]any{"manifests": []any{desc(manifest), desc(manifest)}})
	entries = append(entries, [2]string{"blobs/sha256/" + blobDigest(inner), string(inner)})
	twice, _ := json.Marshal(map[string]any{"manifests": []any{desc(inner)}})
	images, err := readImageFS(outerTar(t, append([][2]string{{"index.json", string(twice)}}, entries...)), keepAll)
	require.NoError(t, err)
	require.Len(t, images, 1)
	// Three levels of index is deeper than any platform image needs.
	middle, _ := json.Marshal(map[string]any{"manifests": []any{desc(inner)}})
	entries = append(entries, [2]string{"blobs/sha256/" + blobDigest(middle), string(middle)})
	deep, _ := json.Marshal(map[string]any{"manifests": []any{desc(middle)}})
	_, err = readImageFS(outerTar(t, append([][2]string{{"index.json", string(deep)}}, entries...)), keepAll)
	require.ErrorContains(t, err, "nest deeper")
}

func TestReadImageFSRefusesZstdAndOversizedFiles(t *testing.T) {
	l := layerTar(t, false, layerEntry{"bin/app", "\x7fELF"})
	manifest, _ := json.Marshal(map[string]any{"layers": []any{map[string]any{
		"mediaType": "application/vnd.oci.image.layer.v1.tar+zstd", "digest": "sha256:" + blobDigest(l)}}})
	index, _ := json.Marshal(map[string]any{"manifests": []any{map[string]any{"digest": "sha256:" + blobDigest(manifest)}}})
	p := outerTar(t, [][2]string{{"index.json", string(index)}, {"blobs/sha256/" + blobDigest(manifest), string(manifest)},
		{"blobs/sha256/" + blobDigest(l), string(l)}})
	images, err := readImageFS(p, keepAll)
	require.NoError(t, err)
	require.Len(t, images[0].Unread, 1)
	require.Contains(t, images[0].Unread[0], "zstd")

	// A manifest whose blob does not match index.json's digest is no image at all.
	bad := outerTar(t, [][2]string{{"index.json", string(index)}, {"blobs/sha256/" + blobDigest(manifest), string(manifest) + " "}})
	_, err = readImageFS(bad, keepAll)
	require.Error(t, err)
}

// rawLayer writes tar headers as given (gzip off), for entry types layerTar
// does not make.
func rawLayer(t *testing.T, hs ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := range hs {
		h := hs[i]
		require.NoError(t, tw.WriteHeader(&h))
		if h.Typeflag == tar.TypeReg {
			_, err := tw.Write(make([]byte, h.Size))
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	return buf.Bytes()
}

// TestReadImageFSFileReplacesADirectory: an upper layer that puts a file or
// a symlink where a lower layer had a directory removes everything below it;
// a directory entry over a directory keeps it.
func TestReadImageFSFileReplacesADirectory(t *testing.T) {
	keepAll := func(string, []byte) bool { return true }
	base := layerTar(t, true, layerEntry{"opt/app/a", "a"}, layerEntry{"opt/lib/b", "b"}, layerEntry{"opt/keep/c", "c"})
	upper := rawLayer(t,
		tar.Header{Name: "opt/app", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1},
		tar.Header{Name: "opt/lib", Typeflag: tar.TypeSymlink, Linkname: "/usr/lib"},
		tar.Header{Name: "opt/keep/", Typeflag: tar.TypeDir, Mode: 0o755})
	p, _ := ociLayout(t, [][]byte{base, upper}, nil)
	images, err := readImageFS(p, keepAll)
	require.NoError(t, err)
	require.Equal(t, []string{"opt/app", "opt/keep/c"}, names(images[0]))
}

// TestReadImageFSHardlinks: a hardlink is the file it links to; a link the
// filter would keep to a file it dropped is named unread, never lost.
func TestReadImageFSHardlinks(t *testing.T) {
	keepDB := func(name string, head []byte) bool {
		return strings.HasPrefix(name, "var/lib/dpkg/") || bytes.HasPrefix(head, []byte("\x7fELF"))
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range []layerEntry{{"usr/bin/tool", "\x7fELF tool"}, {"tmp/status.orig", "Package: openssl\n"}} {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o755, Size: int64(len(e.content)), Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte(e.content))
		require.NoError(t, err)
	}
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "usr/bin/tool2", Typeflag: tar.TypeLink, Linkname: "usr/bin/tool"}))
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "var/lib/dpkg/status", Typeflag: tar.TypeLink, Linkname: "tmp/status.orig"}))
	require.NoError(t, tw.Close())
	p, _ := ociLayout(t, [][]byte{buf.Bytes()}, nil)
	images, err := readImageFS(p, keepDB)
	require.NoError(t, err)
	fs := images[0]
	require.Equal(t, []string{"usr/bin/tool", "usr/bin/tool2", "var/lib/dpkg/status"}, names(fs))
	require.Equal(t, "\x7fELF tool", string(fs.Files["usr/bin/tool2"].data))
	require.Contains(t, fs.Files["var/lib/dpkg/status"].unread, "hardlink to tmp/status.orig")
}

// TestReadImageFSHardlinksAcrossLayers: an upper-layer hardlink to a lower
// layer's file is that file, even under a filter that reads content; one to
// a lower file the filter dropped, or to no file at all, is named unread.
func TestReadImageFSHardlinksAcrossLayers(t *testing.T) {
	keep := func(name string, head []byte) bool {
		return strings.HasPrefix(name, "var/lib/dpkg/") || bytes.HasPrefix(head, []byte("\x7fELF"))
	}
	base := layerTar(t, true, layerEntry{"usr/bin/tool", "\x7fELF tool"}, layerEntry{"tmp/status.orig", "Package: openssl\n"})
	upper := rawLayer(t,
		tar.Header{Name: "usr/bin/tool2", Typeflag: tar.TypeLink, Linkname: "usr/bin/tool"},
		tar.Header{Name: "var/lib/dpkg/status", Typeflag: tar.TypeLink, Linkname: "tmp/status.orig"},
		tar.Header{Name: "usr/bin/ghost", Typeflag: tar.TypeLink, Linkname: "usr/bin/nowhere"})
	p, _ := ociLayout(t, [][]byte{base, upper}, nil)
	images, err := readImageFS(p, keep)
	require.NoError(t, err)
	fs := images[0]
	require.Equal(t, []string{"usr/bin/ghost", "usr/bin/tool", "usr/bin/tool2", "var/lib/dpkg/status"}, names(fs))
	require.Equal(t, "\x7fELF tool", string(fs.Files["usr/bin/tool2"].data))
	require.Contains(t, fs.Files["var/lib/dpkg/status"].unread, "hardlink to tmp/status.orig")
	require.Contains(t, fs.Files["usr/bin/ghost"].unread, "hardlink to usr/bin/nowhere")
}

// TestReadImageFSRefusesADuplicateLargeMetadataEntry: a second index or
// manifest entry is refused whatever its size, so the one read is the one an
// extractor that takes the last entry would see.
func TestReadImageFSRefusesADuplicateLargeMetadataEntry(t *testing.T) {
	l := layerTar(t, false, layerEntry{"etc/os-release", "ID=debian\n"})
	manifest := `[{"Config":"abc.json","Layers":["l1/layer.tar"]}]`
	p := outerTar(t, [][2]string{{"manifest.json", manifest}, {"abc.json", "{}"}, {"l1/layer.tar", string(l)},
		{"manifest.json", manifest + strings.Repeat(" ", maxIndexBlob)}})
	_, err := readImageFS(p, keepAll)
	require.ErrorIs(t, err, errDuplicateTarEntry)
}

// TestReadImageFSChecksTheGzipTrailer: a layer whose gzip checksum is wrong
// past the tar terminator is unread, even with no digest to check it against
// (the docker-archive layout).
func TestReadImageFSChecksTheGzipTrailer(t *testing.T) {
	l := layerTar(t, true, layerEntry{"etc/os-release", "ID=debian\n"})
	p, _ := dockerArchive(t, [][]byte{l}, nil)
	bad := append([]byte(nil), l...)
	bad[len(bad)-8] ^= 0xff // the CRC-32 in the gzip trailer
	images, err := readImageFS(swapLayer(t, p, bad), keepAll)
	require.NoError(t, err)
	require.Len(t, images[0].Unread, 1)
	require.Contains(t, images[0].Unread[0], "layer 0")
}

// TestReadImageFSNoHardlinkResolvesToAPathItsLayerRemoves: every way a layer
// can remove a lower file leaves a hardlink in that same layer to it with no
// bytes: the target is not there to link to, so the link is named unread.
func TestReadImageFSNoHardlinkResolvesToAPathItsLayerRemoves(t *testing.T) {
	removals := map[string][]tar.Header{
		"whiteout of the target":      {{Name: "opt/.wh.a", Typeflag: tar.TypeReg}},
		"whiteout of its directory":   {{Name: ".wh.opt", Typeflag: tar.TypeReg}},
		"opaque directory above it":   {{Name: "opt/.wh..wh..opq", Typeflag: tar.TypeReg}},
		"opaque root":                 {{Name: ".wh..wh..opq", Typeflag: tar.TypeReg}},
		"a file over its directory":   {{Name: "opt", Typeflag: tar.TypeReg, Mode: 0o644}},
		"a symlink over the target":   {{Name: "opt/a", Typeflag: tar.TypeSymlink, Linkname: "/x"}},
		"a directory over the target": {{Name: "opt/a/", Typeflag: tar.TypeDir, Mode: 0o755}},
	}
	for name, rm := range removals {
		t.Run(name, func(t *testing.T) {
			base := layerTar(t, true, layerEntry{"opt/a", "secret"})
			hs := append(append([]tar.Header{}, rm...), tar.Header{Name: "link/b", Typeflag: tar.TypeLink, Linkname: "opt/a"})
			p, _ := ociLayout(t, [][]byte{base, rawLayer(t, hs...)}, nil)
			images, err := readImageFS(p, keepAll)
			require.NoError(t, err)
			if f := images[0].Files["link/b"]; f != nil {
				require.Empty(t, f.data, "the link must not carry the removed file's bytes")
				require.NotEmpty(t, f.unread)
			}
		})
	}
}

// TestReadImageFSNoLayerCostIsQuadraticInItsEntries: no shape of entries
// (here, many files each replacing a directory that holds one) makes a
// layer's processing scale with entries times entries.
func TestReadImageFSNoLayerCostIsQuadraticInItsEntries(t *testing.T) {
	const n = 40000
	hs := make([]tar.Header, 0, 2*n)
	for i := range n {
		hs = append(hs, tar.Header{Name: fmt.Sprintf("d%d/f", i), Typeflag: tar.TypeReg, Mode: 0o644, Size: 1})
	}
	for i := range n {
		hs = append(hs, tar.Header{Name: fmt.Sprintf("d%d", i), Typeflag: tar.TypeReg, Mode: 0o644, Size: 1})
	}
	p, _ := ociLayout(t, [][]byte{rawLayer(t, hs...)}, nil)
	start := time.Now()
	images, err := readImageFS(p, keepAll)
	require.NoError(t, err)
	require.Len(t, images[0].Files, n)
	require.Less(t, time.Since(start), 10*time.Second)
}

func TestPathTreeRemovesASubtreeAndOnlyIt(t *testing.T) {
	tr := newPathTree[int]()
	for i, n := range []string{"a", "a/b", "a/b/c", "a/d", "ab", "x/y"} {
		tr.put(n, i)
	}
	tr.delTree("a", false)
	require.ElementsMatch(t, []string{"ab", "x/y"}, keysOf(tr.m))
	tr.put("a/e", 1)
	require.ElementsMatch(t, []string{"ab", "x/y", "a/e"}, keysOf(tr.m))
	tr.delTree("x", true)
	require.ElementsMatch(t, []string{"ab", "a/e"}, keysOf(tr.m))
	tr.delTree("", true)
	require.Empty(t, tr.m)
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// withEntry rewrites the tarball at p with h added, before or after the
// entries already there.
func withEntry(t *testing.T, p string, h tar.Header, first bool) string {
	t.Helper()
	f, err := os.Open(p)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	add := func() {
		h := h
		require.NoError(t, tw.WriteHeader(&h))
		if h.Typeflag == tar.TypeReg {
			_, err := tw.Write(make([]byte, h.Size))
			require.NoError(t, err)
		}
	}
	if first {
		add()
	}
	tr := tar.NewReader(f)
	for {
		eh, err := tr.Next()
		if err != nil {
			break
		}
		c, err := io.ReadAll(tr)
		require.NoError(t, err)
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: eh.Name, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg}))
		_, err = tw.Write(c)
		require.NoError(t, err)
	}
	if !first {
		add()
	}
	require.NoError(t, tw.Close())
	out := filepath.Join(t.TempDir(), "image.tar")
	require.NoError(t, os.WriteFile(out, buf.Bytes(), 0o600))
	return out
}

// TestReadImageFSNoEntryOfAnyTypeShadowsAnImageMetadataEntry: for every
// metadata entry name the reader trusts and every entry type that is not a
// repeated directory, a second entry of that name, before or after, is
// refused: an extractor takes one of the two and the reader must not have
// taken the other.
func TestReadImageFSNoEntryOfAnyTypeShadowsAnImageMetadataEntry(t *testing.T) {
	l := layerTar(t, true, layerEntry{"etc/os-release", "ID=debian\n"})
	oci, _ := ociLayout(t, [][]byte{l}, nil)
	docker, _ := dockerArchive(t, [][]byte{l}, nil)
	for _, c := range []struct{ layout, p, name string }{{"oci", oci, "index.json"}, {"docker", docker, "manifest.json"}} {
		for typ, h := range map[string]tar.Header{
			"regular":  {Typeflag: tar.TypeReg, Mode: 0o644, Size: 2},
			"symlink":  {Typeflag: tar.TypeSymlink, Linkname: "elsewhere"},
			"hardlink": {Typeflag: tar.TypeLink, Linkname: "elsewhere"},
			"dir":      {Typeflag: tar.TypeDir, Mode: 0o755},
			"fifo":     {Typeflag: tar.TypeFifo},
		} {
			for _, first := range []bool{true, false} {
				h := h
				h.Name = c.name
				_, err := readImageFS(withEntry(t, c.p, h, first), keepAll)
				require.ErrorIs(t, err, errDuplicateTarEntry, "%s %s as %s, first=%v", c.layout, c.name, typ, first)
			}
		}
	}
}

// TestReadImageFSAHardlinkKeepsTheFileItWasMadeFrom: an ordinary replacement of
// the link's target that comes after the link does not touch the link; one that
// comes before it does, and the link is unread. A whiteout or opaque directory
// removing the target leaves the link unread in either order.
func TestReadImageFSAHardlinkKeepsTheFileItWasMadeFrom(t *testing.T) {
	base := layerTar(t, true, layerEntry{"opt/a", "secret"})
	replaceA := []tar.Header{
		{Name: "opt/a", Typeflag: tar.TypeSymlink, Linkname: "/x"},
		{Name: "opt/a/", Typeflag: tar.TypeDir, Mode: 0o755},
	}
	// Whiteouts and opaque directories remove what is below the layer wherever
	// they sit in its archive, so a link to a file they remove is unread in
	// both entry orders.
	removeA := []tar.Header{
		{Name: "opt/.wh.a", Typeflag: tar.TypeReg},
		{Name: ".wh.opt", Typeflag: tar.TypeReg},
		{Name: "opt/.wh..wh..opq", Typeflag: tar.TypeReg},
	}
	link := tar.Header{Name: "link/b", Typeflag: tar.TypeLink, Linkname: "opt/a"}
	for _, r := range replaceA {
		p, _ := ociLayout(t, [][]byte{base, rawLayer(t, link, r)}, nil)
		images, err := readImageFS(p, keepAll)
		require.NoError(t, err)
		f := images[0].Files["link/b"]
		require.NotNil(t, f, "replacement %s after the link", r.Name)
		require.Equal(t, "secret", string(f.data), "replacement %s after the link", r.Name)

		p, _ = ociLayout(t, [][]byte{base, rawLayer(t, r, link)}, nil)
		images, err = readImageFS(p, keepAll)
		require.NoError(t, err)
		if f := images[0].Files["link/b"]; f != nil {
			require.Empty(t, f.data, "replacement %s before the link", r.Name)
			require.NotEmpty(t, f.unread)
		}
	}
	for _, r := range removeA {
		for _, first := range []bool{true, false} {
			entries := []tar.Header{link, r}
			if !first {
				entries = []tar.Header{r, link}
			}
			p, _ := ociLayout(t, [][]byte{base, rawLayer(t, entries[0], entries[1])}, nil)
			images, err := readImageFS(p, keepAll)
			require.NoError(t, err)
			f := images[0].Files["link/b"]
			require.NotNil(t, f, "removal %s, link first=%v", r.Name, first)
			require.Empty(t, f.data, "removal %s, link first=%v: the removed file's bytes must not reach the link", r.Name, first)
			require.NotEmpty(t, f.unread, "removal %s, link first=%v", r.Name, first)
		}
	}
	// A link to that link is the same file.
	p, _ := ociLayout(t, [][]byte{base, rawLayer(t, link,
		tar.Header{Name: "link/c", Typeflag: tar.TypeLink, Linkname: "link/b"},
		tar.Header{Name: "opt/a", Typeflag: tar.TypeSymlink, Linkname: "/x"})}, nil)
	images, err := readImageFS(p, keepAll)
	require.NoError(t, err)
	require.Equal(t, "secret", string(images[0].Files["link/c"].data))
}

// TestReadImageFSRecordsTheFinalSymlinks: a symbolic link is recorded with its
// target as spelt, never followed, and an upper layer's whiteout, opaque
// directory or replacement removes it like any other entry.
func TestReadImageFSRecordsTheFinalSymlinks(t *testing.T) {
	base := rawLayer(t,
		tar.Header{Name: "etc/os-release", Typeflag: tar.TypeSymlink, Linkname: "../usr/lib/os-release"},
		tar.Header{Name: "var/lib/dpkg/status", Typeflag: tar.TypeSymlink, Linkname: "/opt/status"},
		tar.Header{Name: "opt/x/a", Typeflag: tar.TypeSymlink, Linkname: "b"},
		tar.Header{Name: "srv/gone", Typeflag: tar.TypeSymlink, Linkname: "/x"},
		tar.Header{Name: "srv/file", Typeflag: tar.TypeSymlink, Linkname: "/x"})
	upper := rawLayer(t,
		tar.Header{Name: "srv/.wh.gone", Typeflag: tar.TypeReg},
		tar.Header{Name: "opt/x/.wh..wh..opq", Typeflag: tar.TypeReg},
		tar.Header{Name: "srv/file", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1},
		tar.Header{Name: "lib", Typeflag: tar.TypeSymlink, Linkname: "usr/lib"})
	p, _ := ociLayout(t, [][]byte{base, upper}, nil)
	images, err := readImageFS(p, keepAll)
	require.NoError(t, err)
	require.Equal(t, map[string]string{
		"etc/os-release":      "../usr/lib/os-release",
		"var/lib/dpkg/status": "/opt/status",
		"lib":                 "usr/lib",
	}, images[0].Symlinks)
	require.Equal(t, []string{"srv/file"}, names(images[0]), "a link is not a file")

	// A hardlink to a symbolic link is that symbolic link, whether the link
	// is in its own layer or a lower one, unless the layer removes it.
	lower := rawLayer(t, tar.Header{Name: "opt/low", Typeflag: tar.TypeSymlink, Linkname: "/srv/a"},
		tar.Header{Name: "opt/hidden", Typeflag: tar.TypeSymlink, Linkname: "/srv/b"})
	same := rawLayer(t,
		tar.Header{Name: "opt/here", Typeflag: tar.TypeSymlink, Linkname: "/srv/c"},
		tar.Header{Name: "var/lib/dpkg/status", Typeflag: tar.TypeLink, Linkname: "opt/here"},
		tar.Header{Name: "etc/os-release", Typeflag: tar.TypeLink, Linkname: "opt/low"},
		tar.Header{Name: "opt/.wh.hidden", Typeflag: tar.TypeReg},
		tar.Header{Name: "etc/hidden", Typeflag: tar.TypeLink, Linkname: "opt/hidden"})
	p, _ = ociLayout(t, [][]byte{lower, same}, nil)
	images, err = readImageFS(p, keepAll)
	require.NoError(t, err)
	require.Equal(t, map[string]string{
		"opt/low": "/srv/a", "opt/here": "/srv/c",
		"var/lib/dpkg/status": "/srv/c", "etc/os-release": "/srv/a",
	}, images[0].Symlinks)
}

// TestReadVerifiedImageFSIsBoundToTheProductDigest: the tarball is read only
// as the bytes the product attestor recorded; any other digest, or none, is
// refused before an inventory could be signed under it.
func TestReadVerifiedImageFSIsBoundToTheProductDigest(t *testing.T) {
	p, md := ociLayout(t, [][]byte{layerTar(t, true, layerEntry{"etc/os-release", "ID=debian\n"})}, nil)
	raw, err := os.ReadFile(p)
	require.NoError(t, err)
	images, err := readVerifiedImageFS(p, keepAll, blobDigest(raw))
	require.NoError(t, err)
	require.Equal(t, md, images[0].ManifestDigest)
	require.Equal(t, []string{"etc/os-release"}, names(images[0]))

	_, err = readVerifiedImageFS(p, keepAll, blobDigest([]byte("another tarball")))
	require.ErrorIs(t, err, errArchiveChanged)
	for _, want := range []string{"", "sha256:" + blobDigest(raw), strings.ToUpper(blobDigest(raw))} {
		_, err = readVerifiedImageFS(p, keepAll, want)
		require.Error(t, err, "want %q", want)
	}
	// A tarball cut short is still hashed to its end, and refused when it is
	// not the product.
	require.NoError(t, os.WriteFile(p, raw[:len(raw)-1024], 0o600))
	_, err = readVerifiedImageFS(p, keepAll, blobDigest(raw))
	require.ErrorIs(t, err, errArchiveChanged)

	// Each pass verifies on its own: the layer pass refuses a tarball that
	// changed after the metadata pass read it.
	require.NoError(t, os.WriteFile(p, raw, 0o600))
	refs, err := imageRefs(mustSmall(t, p))
	require.NoError(t, err)
	_, err = readLayers(p, refs, keepAll, false, blobDigest(raw))
	require.NoError(t, err)
	_, err = readLayers(p, refs, keepAll, false, blobDigest([]byte("another tarball")))
	require.ErrorIs(t, err, errArchiveChanged)
}

func mustSmall(t *testing.T, p string) map[string][]byte {
	t.Helper()
	small, err := readSmallEntries(p, "")
	require.NoError(t, err)
	return small
}
