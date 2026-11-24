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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func hexOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func execPaths(ie ImageExecutables) map[string]Executable {
	out := map[string]Executable{}
	for _, f := range ie.Files {
		out[f.Path] = f
	}
	return out
}

// The digest is of the bytes in the image, whatever the file is called, and non-executables are not listed.
func TestReadImageExecutablesDigestsFinalFilesystem(t *testing.T) {
	base := layerTar(t, true,
		layerEntry{"usr/bin/app", "\x7fELF old"},
		layerEntry{"usr/bin/gone", "\x7fELF gone"},
		layerEntry{"usr/lib/libx.so.1", "\x7fELF lib"},
		layerEntry{"etc/os-release", "ID=wolfi\n"},
		layerEntry{"usr/bin/run.sh", "#!/bin/sh\necho\n"},
		layerEntry{"usr/bin/win.exe", "MZ\x90\x00"},
	)
	upper := layerTar(t, true,
		layerEntry{"usr/bin/app", "\x7fELF new"},
		layerEntry{"usr/bin/.wh.gone", ""},
	)
	p, md := ociLayout(t, [][]byte{base, upper}, nil)
	got, err := ReadImageExecutables(p)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, md, got[0].ManifestDigest)
	require.Empty(t, got[0].Unread)
	byPath := execPaths(got[0])
	require.Len(t, byPath, 4, "the config file is not an executable and the whited-out one is gone: %v", byPath)
	require.Equal(t, hexOf("\x7fELF new"), byPath["usr/bin/app"].SHA256, "the upper layer's bytes, not the lower layer's")
	require.Equal(t, int64(len("\x7fELF new")), byPath["usr/bin/app"].Size)
	require.Equal(t, "elf", byPath["usr/bin/app"].Kind)
	require.Equal(t, hexOf("\x7fELF lib"), byPath["usr/lib/libx.so.1"].SHA256)
	require.Equal(t, "script", byPath["usr/bin/run.sh"].Kind)
	require.Equal(t, "pe", byPath["usr/bin/win.exe"].Kind)
	require.NotContains(t, byPath, "usr/bin/gone")
	require.Equal(t, []string{"usr/bin/app", "usr/bin/run.sh", "usr/bin/win.exe", "usr/lib/libx.so.1"},
		[]string{got[0].Files[0].Path, got[0].Files[1].Path, got[0].Files[2].Path, got[0].Files[3].Path}, "sorted by path")
}

// Selection is by header: an ELF with a data-looking name is listed, a text file named like a binary is not.
func TestExecutableSelectionIsByHeaderNotName(t *testing.T) {
	l := layerTar(t, true, layerEntry{"opt/data.txt", "\x7fELF hidden"}, layerEntry{"usr/bin/looks-like-a-binary", "plain text"})
	p, _ := ociLayout(t, [][]byte{l}, nil)
	got, err := ReadImageExecutables(p)
	require.NoError(t, err)
	byPath := execPaths(got[0])
	require.Contains(t, byPath, "opt/data.txt")
	require.NotContains(t, byPath, "usr/bin/looks-like-a-binary")
}

// Digest mode retains no bytes: the file is identified and its content is not held.
func TestDigestModeKeepsNoBytes(t *testing.T) {
	l := layerTar(t, true, layerEntry{"bin/a", "\x7fELF payload"})
	p, _ := ociLayout(t, [][]byte{l}, nil)
	images, err := readImageFSDigest(p, keepAll)
	require.NoError(t, err)
	f := images[0].Files["bin/a"]
	require.NotNil(t, f)
	require.Nil(t, f.data)
	require.Equal(t, hexOf("\x7fELF payload"), f.sha256)
}

// A readable base layer's digest must not be reported when a later layer failed verification: that layer may have
// replaced the file.
func TestUnreadUpperLayerSuppressesTheBaseListing(t *testing.T) {
	base := layerTar(t, true, layerEntry{"bin/a", "\x7fELF base"})
	upper := layerTar(t, true, layerEntry{"bin/a", "\x7fELF upper"})
	evil := layerTar(t, true, layerEntry{"bin/a", "\x7fELF forged"})
	p, _ := dockerArchive(t, [][]byte{base, upper}, nil)
	got, err := ReadImageExecutables(swapLayerAt(t, p, 1, evil))
	require.NoError(t, err)
	require.NotEmpty(t, got[0].Unread)
	require.Empty(t, got[0].Files, "the base layer's bin/a is not the final file")
}

// Every universal and thin Mach-O header is recognized, and CA FE BA BE is labelled for what it is: ambiguous.
func TestExecutableKinds(t *testing.T) {
	for head, want := range map[string]string{
		"\x7fELF": "elf", "MZ\x90\x00": "pe", "#!/b": "script",
		"\xfe\xed\xfa\xce": "macho", "\xfe\xed\xfa\xcf": "macho", "\xce\xfa\xed\xfe": "macho", "\xcf\xfa\xed\xfe": "macho",
		"\xca\xfe\xba\xbe": "fat-or-class", "\xbe\xba\xfe\xca": "fat-or-class",
		"\xca\xfe\xba\xbf": "fat-or-class", "\xbf\xba\xfe\xca": "fat-or-class",
		"text": "", "": "",
	} {
		require.Equal(t, want, executableKind([]byte(head)), "%q", head)
	}
}

// A file whose logical bytes exceed what is left of the image's hash budget is named unread, not listed. The entry
// is read directly so the layer-level bounds cannot be what refuses it.
func TestHashBoundNamesTheFileUnread(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	body := "\x7fELF " + strings.Repeat("x", 64)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "bin/a", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}))
	_, err := tw.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	tr := tar.NewReader(&buf)
	h, err := tr.Next()
	require.NoError(t, err)

	l := &imageLayer{files: newPathTree[*imageFile](), heads: newPathTree[[]byte](), links: newPathTree[string](), replaced: map[string]bool{}}
	kept := &keptBudget{digest: true, total: maxDecompressedImageSize - 16}
	require.NoError(t, l.readRegular(tr, h, "bin/a", keepExecutable, kept))
	f := l.files.m["bin/a"]
	require.NotNil(t, f)
	require.Contains(t, f.unread, "bin/a")
	require.Contains(t, f.unread, "bound on bytes hashed")
	require.Empty(t, f.sha256)
}

// A layer that does not match its config's diff id is unread, so no file of it is listed and Unread says so:
// the caller must not read Files as the final filesystem.
func TestReadImageExecutablesNamesAnUnreadLayer(t *testing.T) {
	l := layerTar(t, true, layerEntry{"bin/a", "\x7fELF a"})
	evil := layerTar(t, true, layerEntry{"bin/a", "\x7fELF evil"})
	p, _ := dockerArchive(t, [][]byte{l}, nil)
	got, err := ReadImageExecutables(swapLayer(t, p, evil))
	require.NoError(t, err)
	require.NotEmpty(t, got[0].Unread)
	require.Contains(t, got[0].Unread[0], "diff_id")
	require.Empty(t, got[0].Files)
}

// swapLayerAt rewrites the docker archive at p with l<i>/layer.tar replaced by b.
func swapLayerAt(t *testing.T, p string, i int, b []byte) string {
	t.Helper()
	f, err := os.Open(p)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	entries := [][2]string{}
	tr := tar.NewReader(f)
	want := fmt.Sprintf("l%d/layer.tar", i)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		c, err := io.ReadAll(tr)
		require.NoError(t, err)
		if h.Name == want {
			c = b
		}
		entries = append(entries, [2]string{h.Name, string(c)})
	}
	return outerTar(t, entries)
}
