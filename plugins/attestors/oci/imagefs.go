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
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"strings"
)

// The final filesystem of each image in an image tarball
// (docs/design/planned/image-inventory-attestor.md): the docker-archive layout
// (manifest.json) and the OCI image layout (index.json, blobs/sha256/...),
// layers applied in order with whiteouts, keeping only the files the image
// inventory reads. A layer that cannot be read is named, never skipped.

const (
	// maxIndexBlob bounds an index, manifest or config read whole, and
	// maxSmallTotal every entry small enough to be one: a tarball of many
	// small entries is refused before it exhausts memory.
	maxIndexBlob = 4 << 20
	// maxIndexDepth bounds nested indexes (an index of platform indexes is
	// depth 2); maxImages bounds the images one tarball may describe.
	maxIndexDepth = 2
	maxImages     = 64
	// maxKeptFile bounds one kept file; maxKeptTotal bounds them all for one
	// tarball. A file over either is named as unread, not truncated.
	maxKeptFile  = 128 << 20
	maxKeptTotal = 1 << 30
)

// maxSmallTotal is a var so a test can lower it.
var maxSmallTotal int64 = 64 << 20

// imageFile is one kept regular file of an image's final filesystem.
type imageFile struct {
	data []byte
	// sha256 (hex) and size are set instead of data in digest mode: the file's bytes were streamed
	// through the hash and not retained, so a file larger than maxKeptFile is still identified.
	sha256 string
	size   int64
	// head is the file's first bytes in digest mode, which name its format.
	head []byte
	// unread names why data is absent (over the size bounds).
	unread string
}

// imageFS is one image's final filesystem, restricted to the files keep chose.
type imageFS struct {
	// ManifestDigest is the OCI manifest digest (sha256 hex); ImageID is the
	// docker-archive config digest. One of them is set.
	ManifestDigest string
	ImageID        string
	Files          map[string]*imageFile
	// Unread names every layer, or file, that could not be read.
	Unread []string
	// Symlinks is every symbolic link of the final filesystem, by path, to
	// its target as the layer spells it. Nothing here follows them.
	Symlinks map[string]string
}

// errNotImage: the tarball holds neither image layout. Any other error is an
// image that could not be read.
var errNotImage = errors.New("image tarball holds neither index.json nor manifest.json")

// keepFunc chooses the files to keep from a file's path and first bytes.
type keepFunc func(name string, head []byte) bool

// imageLayer is what one layer adds and removes.
type imageLayer struct {
	whiteouts []string // paths a .wh. entry deletes from lower layers
	opaque    []string // directories a .wh..wh..opq entry clears
	files     *pathTree[*imageFile]
	// replaced is every path an entry of this layer writes, kept or not;
	// true when the entry is not a directory, so it also removes whatever a
	// lower layer had below that path.
	replaced map[string]bool
	// heads is the first bytes of every regular file of this layer, kept or
	// not, for a hardlink to one the filter dropped.
	heads *pathTree[[]byte]
	// links is every hardlink to a file no earlier entry of this layer
	// wrote, by link name: its target is in a lower layer, resolved when the
	// image is composed.
	links *pathTree[string]
	// symlinks is every symbolic link this layer writes, by name, to its
	// target as the entry spells it.
	symlinks *pathTree[string]
	// diffID is the sha256 (hex) of the layer's uncompressed tar stream, what
	// an image config's rootfs.diff_ids names.
	diffID string
	err    error
	// gone is what the entries read so far remove from the filesystem below,
	// kept as they arrive: a hardlink names the filesystem as the entries
	// before it left it, not as the whole layer does.
	gone removals
}

// layerRef is a layer an image names: the tar entry holding it and, for the
// OCI layout, the digest that entry must have.
type layerRef struct {
	entry, digest, mediaType string
	// diffID is the uncompressed digest the image config names for this
	// layer (docker-archive), "" when the layout has no config to bind to.
	diffID string
}

type imageRef struct {
	manifestDigest, imageID string
	layers                  []layerRef
}

// readImageFS reads every image in the tarball at p, keeping the bytes of each file keep chooses.
func readImageFS(p string, keep keepFunc) ([]imageFS, error) {
	return readImageFSMode(p, keep, false, "")
}

// readVerifiedImageFS is readImageFS over a product whose sha256 the product
// attestor recorded. Each read of p hashes the whole file through the stream
// the tar reader parses and fails with errArchiveChanged unless it is
// wantSHA256, so a tarball replaced after product collection is never read as
// the product. A wantSHA256 that is not a sha256 binds nothing and is refused.
func readVerifiedImageFS(p string, keep keepFunc, wantSHA256 string) ([]imageFS, error) {
	if !validSHA256Hex(wantSHA256) {
		return nil, errors.New("no recorded sha256 binds the image tarball")
	}
	return readImageFSMode(p, keep, false, wantSHA256)
}

// readImageFSDigest is readImageFS that streams each chosen file through sha256 and keeps its digest and
// size, not its bytes. Layers are verified exactly as readImageFS does; only the retained form differs.
func readImageFSDigest(p string, keep keepFunc) ([]imageFS, error) {
	return readImageFSMode(p, keep, true, "")
}

func readImageFSMode(p string, keep keepFunc, digest bool, wantSHA256 string) ([]imageFS, error) {
	small, err := readSmallEntries(p, wantSHA256)
	if err != nil {
		return nil, err
	}
	refs, err := imageRefs(small)
	if err != nil {
		return nil, err
	}
	layers, err := readLayers(p, refs, keep, digest, wantSHA256)
	if err != nil {
		return nil, err
	}
	out := make([]imageFS, 0, len(refs))
	for _, r := range refs {
		out = append(out, composeImage(r, layers, keep))
	}
	return out, nil
}

// archiveRead is one pass over an image tarball. With want set, every byte
// the tar reader consumes also goes through sha256, and verify hashes the rest
// of the file and compares the whole digest to want.
type archiveRead struct {
	f    *os.File
	r    io.Reader
	h    hash.Hash
	want string
}

func openArchive(p, want string) (*archiveRead, error) {
	f, err := os.Open(p) // #nosec G304 -- a product path the attestation context resolved
	if err != nil {
		return nil, err
	}
	a := &archiveRead{f: f, r: f, want: want}
	if want != "" {
		a.h = sha256.New()
		a.r = io.TeeReader(f, a.h)
	}
	return a, nil
}

func (a *archiveRead) verify() error {
	if a.want == "" {
		return nil
	}
	_, err := finishArchiveDigest(a.r, a.h, a.want)
	return err
}

// readSmallEntries is every regular entry small enough to be an index,
// manifest or config, by cleaned name.
func readSmallEntries(p, wantSHA256 string) (map[string][]byte, error) {
	a, err := openArchive(p, wantSHA256)
	if err != nil {
		return nil, err
	}
	defer func() { _ = a.f.Close() }()
	out, err := smallEntriesOf(tar.NewReader(a.r))
	if err != nil {
		return nil, err
	}
	if err := a.verify(); err != nil {
		return nil, err
	}
	return out, nil
}

// smallEntriesOf is readSmallEntries over one tar stream, read to its end.
func smallEntriesOf(tr *tar.Reader) (map[string][]byte, error) {
	out := map[string][]byte{}
	seen := map[string]byte{}
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("image tarball: %w", err)
		}
		name := tarEntryKey(h.Name)
		// A duplicate is refused whatever its size or type: a small index.json
		// followed by a large one, or by a symlink or hardlink of the same
		// name, is a different image to an extractor that takes the last
		// entry. Only a directory repeated as a directory is harmless.
		if prev, dup := seen[name]; dup && !(prev == tar.TypeDir && h.Typeflag == tar.TypeDir) {
			return nil, fmt.Errorf("%w: %s", errDuplicateTarEntry, name)
		}
		seen[name] = h.Typeflag
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if h.Size > maxIndexBlob {
			continue
		}
		if total += h.Size; total > maxSmallTotal {
			return nil, fmt.Errorf("image tarball holds more than %d bytes of entries small enough to be metadata", maxSmallTotal)
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxIndexBlob))
		if err != nil {
			return nil, fmt.Errorf("image tarball entry %s: %w", name, err)
		}
		out[name] = b
	}
}

// imageRefs is each image the tarball describes, with its layers in order.
func imageRefs(small map[string][]byte) ([]imageRef, error) {
	if raw, ok := small["index.json"]; ok {
		return ociRefs(small, raw)
	}
	if raw, ok := small["manifest.json"]; ok {
		ms, err := decodeManifestList(raw)
		if err != nil {
			return nil, err
		}
		out := make([]imageRef, 0, len(ms))
		for _, m := range ms {
			r, err := dockerRef(small, m)
			if err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, nil
	}
	return nil, errNotImage
}

// dockerRef is one manifest.json entry bound to its config: the config entry
// must be named by its own sha256 and its rootfs.diff_ids must list one
// digest per layer, so the identity reported for these files is the config's
// and a layer swapped for another valid tar is caught when the layer is read.
func dockerRef(small map[string][]byte, m Manifest) (imageRef, error) {
	key := tarEntryKey(m.Config)
	raw, ok := small[key]
	if !ok {
		return imageRef{}, fmt.Errorf("image config %q is not in the tarball", m.Config)
	}
	// <hex>.json (docker save) or sha256:<hex> (crane pull --format=tarball).
	id := strings.TrimPrefix(strings.TrimSuffix(path.Base(key), ".json"), "sha256:")
	if sum := sha256.Sum256(raw); !validSHA256Hex(id) || hex.EncodeToString(sum[:]) != id {
		return imageRef{}, fmt.Errorf("image config %q is not named by its own sha256", m.Config)
	}
	var cfg struct {
		RootFS *struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.RootFS == nil {
		return imageRef{}, fmt.Errorf("image config %q has no rootfs", m.Config)
	}
	if len(cfg.RootFS.DiffIDs) != len(m.Layers) {
		return imageRef{}, fmt.Errorf("image config %q lists %d diff_ids for %d layers", m.Config, len(cfg.RootFS.DiffIDs), len(m.Layers))
	}
	r := imageRef{imageID: id}
	for i, l := range m.Layers {
		d, ok := digestHex(cfg.RootFS.DiffIDs[i])
		if !ok {
			return imageRef{}, fmt.Errorf("image config %q has diff_id %q, not a sha256 digest", m.Config, cfg.RootFS.DiffIDs[i])
		}
		r.layers = append(r.layers, layerRef{entry: tarEntryKey(l), diffID: d})
	}
	return r, nil
}

type ociDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
}

// ociRefs follows index.json to each image manifest, one nested index deep
// (a multi-platform image), and each manifest to its layers.
func ociRefs(small map[string][]byte, index []byte) ([]imageRef, error) {
	w := &ociWalk{small: small, seen: map[string]bool{}}
	if err := w.index(index, 1); err != nil {
		return nil, err
	}
	return w.out, nil
}

// ociWalk follows index.json at most maxIndexDepth indexes deep, reads each
// manifest digest once, and refuses a tarball that describes more than
// maxImages images: a chain of indexes naming each other cannot multiply.
type ociWalk struct {
	small map[string][]byte
	seen  map[string]bool
	out   []imageRef
}

func (w *ociWalk) index(raw []byte, depth int) error {
	var idx ociManifest
	if err := json.Unmarshal(raw, &idx); err != nil || len(idx.Manifests) == 0 {
		return errors.New("an image index names no manifest")
	}
	for _, d := range idx.Manifests {
		if w.seen[d.Digest] {
			continue
		}
		w.seen[d.Digest] = true
		if len(w.seen) > maxImages*maxIndexDepth {
			return fmt.Errorf("the image index names more than %d manifests", maxImages*maxIndexDepth)
		}
		blob, m, err := w.manifest(d.Digest)
		if err != nil {
			return err
		}
		if m.Manifests != nil { // a nested index: one image per platform
			if depth >= maxIndexDepth {
				return fmt.Errorf("image indexes nest deeper than %d", maxIndexDepth)
			}
			if err := w.index(blob, depth+1); err != nil {
				return err
			}
			continue
		}
		if err := w.image(d.Digest, *m.Layers); err != nil {
			return err
		}
	}
	return nil
}

// ociManifest is an image manifest, or a nested index when Manifests is set.
// The fields are pointers so a document with neither (null, {}, a config) is
// told apart from an image with an empty layer list.
type ociManifest struct {
	Manifests []ociDescriptor  `json:"manifests"`
	Layers    *[]ociDescriptor `json:"layers"`
}

// manifest reads the blob a descriptor names, checked against its digest.
func (w *ociWalk) manifest(digest string) ([]byte, ociManifest, error) {
	var m ociManifest
	blob, err := ociBlob(w.small, digest)
	if err != nil {
		return nil, m, err
	}
	if err := json.Unmarshal(blob, &m); err != nil {
		return nil, m, fmt.Errorf("manifest %s: %w", digest, err)
	}
	if m.Manifests == nil && m.Layers == nil {
		return nil, m, fmt.Errorf("blob %s is neither an image manifest nor an index", digest)
	}
	if m.Manifests != nil && len(m.Manifests) == 0 {
		return nil, m, fmt.Errorf("index %s names no manifest", digest)
	}
	return blob, m, nil
}

// image records one image manifest's layers, bottom first.
func (w *ociWalk) image(digest string, layers []ociDescriptor) error {
	if len(w.out) == maxImages {
		return fmt.Errorf("the tarball describes more than %d images", maxImages)
	}
	r := imageRef{manifestDigest: strings.TrimPrefix(digest, "sha256:")}
	for _, l := range layers {
		hexd, ok := digestHex(l.Digest)
		if !ok {
			return fmt.Errorf("manifest %s names a layer with digest %q", digest, l.Digest)
		}
		r.layers = append(r.layers, layerRef{entry: "blobs/sha256/" + hexd, digest: hexd, mediaType: l.MediaType})
	}
	w.out = append(w.out, r)
	return nil
}

// ociBlob is a small blob, checked against the digest that names it.
func ociBlob(small map[string][]byte, digest string) ([]byte, error) {
	hexd, ok := digestHex(digest)
	if !ok {
		return nil, fmt.Errorf("descriptor digest %q is not sha256", digest)
	}
	raw, ok := small["blobs/sha256/"+hexd]
	if !ok {
		return nil, fmt.Errorf("blob %s is not in the tarball", digest)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != hexd {
		return nil, fmt.Errorf("blob %s does not match its digest", digest)
	}
	return raw, nil
}

func digestHex(digest string) (string, bool) {
	h, ok := strings.CutPrefix(digest, "sha256:")
	return h, ok && validSHA256Hex(h)
}

func validSHA256Hex(h string) bool {
	if len(h) != 64 {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil && strings.ToLower(h) == h
}

// readLayers reads each named layer once, in tar order.
func readLayers(p string, refs []imageRef, keep keepFunc, digest bool, wantSHA256 string) (map[string]*imageLayer, error) {
	want := map[string]layerRef{}
	for _, r := range refs {
		for _, l := range r.layers {
			want[l.entry] = l
		}
	}
	a, err := openArchive(p, wantSHA256)
	if err != nil {
		return nil, err
	}
	defer func() { _ = a.f.Close() }()
	out := map[string]*imageLayer{}
	budget := &decompressionBudget{limit: maxDecompressedImageSize}
	kept := &keptBudget{digest: digest}
	tr := tar.NewReader(a.r)
	for {
		h, err := tr.Next()
		if err != nil {
			// io.EOF, or the outer tarball ended early: every layer not yet
			// read is unread, and composeImage names each missing layer.
			// Either way the bytes read must be the product's.
			if verr := a.verify(); verr != nil {
				return nil, verr
			}
			return out, nil
		}
		ref, ok := want[tarEntryKey(h.Name)]
		if !ok || h.Typeflag != tar.TypeReg {
			continue
		}
		if _, dup := out[ref.entry]; dup {
			return nil, fmt.Errorf("%w: %s", errDuplicateTarEntry, ref.entry)
		}
		out[ref.entry] = readLayer(tr, ref, keep, budget, kept)
	}
}

// readLayer reads one layer blob: verified against its digest when the
// layout names one, decompressed if gzip, refused if any other compression.
func readLayer(r io.Reader, ref layerRef, keep keepFunc, budget *decompressionBudget, kept *keptBudget) *imageLayer {
	l := &imageLayer{files: newPathTree[*imageFile](), replaced: map[string]bool{}, heads: newPathTree[[]byte](), links: newPathTree[string](),
		symlinks: newPathTree[string]()}
	l.gone = removals{opaque: map[string]bool{}, whiteouts: map[string]bool{}, replaced: l.replaced}
	if strings.Contains(ref.mediaType, "zstd") {
		l.err = errors.New("zstd-compressed layers are not read")
		return l
	}
	h := sha256.New()
	buffered := bufio.NewReaderSize(io.TeeReader(r, h), sniffLen)
	head, _ := buffered.Peek(2)
	var src io.Reader = buffered
	if bytes.Equal(head, []byte{0x1f, 0x8b}) {
		gz, err := gzip.NewReader(buffered)
		if err != nil {
			l.err = err
			return l
		}
		defer func() { _ = gz.Close() }()
		src = gz
	}
	capped := &cappedReader{r: src, limit: maxDecompressedLayerSize, budget: budget}
	diff := sha256.New()
	tarStream := io.TeeReader(capped, diff)
	l.err = applyLayerEntries(tar.NewReader(tarStream), l, keep, kept)
	// Drain past the tar terminator through the bounded decompressor, so a
	// corrupt gzip trailer (checked only at its end) makes the layer unread.
	if l.err == nil {
		if _, err := io.Copy(io.Discard, tarStream); err != nil {
			l.err = err
		}
	}
	l.diffID = hex.EncodeToString(diff.Sum(nil))
	if l.err == nil && (capped.exceeded() || budget.exceeded()) {
		l.err = errors.New("the layer exceeds the decompression bounds")
	}
	if _, err := io.Copy(io.Discard, buffered); l.err == nil && err != nil {
		l.err = err
	}
	if ref.digest != "" && l.err == nil && hex.EncodeToString(h.Sum(nil)) != ref.digest {
		l.err = errors.New("the layer does not match its digest")
	}
	return l
}

// applyLayerEntries records one layer's whiteouts and kept files.
func applyLayerEntries(tr *tar.Reader, l *imageLayer, keep keepFunc, kept *keptBudget) error {
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		dir, base := path.Split(name)
		switch {
		case base == ".wh..wh..opq":
			d := strings.TrimSuffix(dir, "/")
			l.opaque = append(l.opaque, d)
			l.gone.opaque[d] = true
			continue
		case strings.HasPrefix(base, ".wh."):
			w := dir + strings.TrimPrefix(base, ".wh.")
			l.whiteouts = append(l.whiteouts, w)
			l.gone.whiteouts[w] = true
			continue
		}
		// Any entry at a path replaces what a lower layer, or an earlier
		// entry of this layer, put there, whether or not it is kept: a kept
		// file overwritten by one the caller filters out is gone. A file,
		// symlink or link in place of a directory removes the tree below it.
		l.replace(name, h.Typeflag != tar.TypeDir)
		switch h.Typeflag {
		case tar.TypeLink:
			linkHardlink(l, name, strings.TrimPrefix(path.Clean("/"+h.Linkname), "/"), keep)
		case tar.TypeSymlink:
			l.symlinks.put(name, h.Linkname)
		case tar.TypeReg:
			if err := l.readRegular(tr, h, name, keep, kept); err != nil {
				return err
			}
		}
	}
}

// replace records that an entry of this layer writes name: it hides what a
// lower layer, or an earlier entry of this one, put there, and an entry that
// is not a directory also hides the tree below it.
func (l *imageLayer) replace(name string, notDir bool) {
	l.replaced[name] = l.replaced[name] || notDir
	if notDir {
		l.files.delTree(name, false)
		l.links.delTree(name, false)
		l.heads.delTree(name, false)
		l.symlinks.delTree(name, false)
	} else {
		l.files.del(name)
		l.links.del(name)
		l.heads.del(name)
		l.symlinks.del(name)
	}
}

// readRegular reads a regular file entry the filter keeps, whole and within
// the bounds; its first bytes are kept either way, for a hardlink to it.
func (l *imageLayer) readRegular(tr io.Reader, h *tar.Header, name string, keep keepFunc, kept *keptBudget) error {
	head := make([]byte, 4)
	n, _ := io.ReadFull(tr, head)
	l.heads.put(name, head[:n:n])
	if !keep(name, head[:n]) {
		return nil
	}
	if kept.digest {
		// Hash the rest of the entry as it streams: constant memory, whatever the size. The decompression
		// budget already bounds the bytes a layer can force through here.
		sum := sha256.New()
		_, _ = sum.Write(head[:n])
		// A sparse entry's holes are zeros the tar reader synthesizes without drawing on the decompression
		// budget, so the logical bytes hashed are bounded here: per file, and for the whole tarball.
		limit := min(maxDecompressedLayerSize, maxDecompressedImageSize-kept.total)
		rest, err := io.Copy(sum, io.LimitReader(tr, limit+1))
		if err != nil {
			return err
		}
		if rest > limit {
			l.files.put(name, &imageFile{unread: fmt.Sprintf("%s exceeds the bound on bytes hashed", name)})
			return nil
		}
		kept.total += rest
		l.files.put(name, &imageFile{sha256: hex.EncodeToString(sum.Sum(nil)), size: int64(n) + rest, head: head[:n:n]})
		return nil
	}
	if h.Size > maxKeptFile || kept.total+h.Size > maxKeptTotal {
		l.files.put(name, &imageFile{unread: fmt.Sprintf("%s (%d bytes) exceeds the bounds for a file read whole", name, h.Size)})
		return nil
	}
	rest, err := io.ReadAll(tr)
	if err != nil {
		return err
	}
	kept.total += h.Size
	l.files.put(name, &imageFile{data: append(head[:n:n], rest...)})
	return nil
}

// keptBudget is the bytes of whole files kept so far in one tarball, and whether files are digested instead.
type keptBudget struct {
	total  int64
	digest bool
}

// linkHardlink adds a hardlink entry: the same file as target. A target an
// earlier entry of this layer wrote is resolved here; a target the filter
// dropped is read nowhere, so a link the filter would keep is named unread
// rather than lost. Any other target is in a lower layer, resolved by
// composeImage.
func linkHardlink(l *imageLayer, name, target string, keep keepFunc) {
	if t, ok := l.symlinks.m[target]; ok {
		// A hardlink to a symbolic link is that symbolic link.
		l.symlinks.put(name, t)
		return
	}
	head, ok := l.heads.m[target]
	if !ok {
		if lt, chained := l.links.m[target]; chained {
			// The same file as the earlier link, which saw the layer as it was then.
			l.links.put(name, lt)
			return
		}
		if f, ok := l.files.m[target]; ok {
			l.files.put(name, f)
			return
		}
		if l.gone.removes(target) {
			l.files.put(name, &imageFile{unread: fmt.Sprintf("%s is a hardlink to %s, which this layer removes", name, target)})
			return
		}
		l.links.put(name, target)
		return
	}
	l.heads.put(name, head)
	if f, ok := l.files.m[target]; ok {
		if f.unread != "" || keep(name, head) {
			l.files.put(name, f)
		}
		return
	}
	if keep(name, head) {
		l.files.put(name, &imageFile{unread: fmt.Sprintf("%s is a hardlink to %s, which was not read", name, target)})
	}
}

// resolveLowerLink is a hardlink to target in the filesystem below the
// layer holding it: that file if kept, named unread if the filter would keep
// the link but dropped its target, or if target is in no lower layer.
//
// hidden is whether the layer's whiteouts or opaque directories remove target.
// Those apply to the filesystem below the layer whatever their position in its
// archive, so a link to a file they remove has nothing to point at even when
// the link comes first. An ordinary replacement of target is order-dependent
// and is handled by the caller's entry order, not here.
func resolveLowerLink(files *pathTree[*imageFile], heads *pathTree[[]byte], name, target string, keep keepFunc, hidden bool) *imageFile {
	head, ok := heads.m[target]
	if !ok {
		return &imageFile{unread: fmt.Sprintf("%s is a hardlink to %s, which no lower layer holds", name, target)}
	}
	if hidden {
		if keep(name, head) {
			return &imageFile{unread: fmt.Sprintf("%s is a hardlink to %s, which this layer removes", name, target)}
		}
		return nil
	}
	if f, ok := files.m[target]; ok {
		if f.unread != "" || keep(name, head) {
			return f
		}
		return nil
	}
	if keep(name, head) {
		return &imageFile{unread: fmt.Sprintf("%s is a hardlink to %s, which was not read", name, target)}
	}
	return nil
}

// removals indexes what a layer removes from the filesystem below it, so
// "does this layer remove p" is a walk up p's parents, not a scan.
type removals struct {
	opaque, whiteouts map[string]bool
	replaced          map[string]bool
}

// removes reports whether the layer deletes p from the filesystem below it:
// p itself or any parent is whited out, p is replaced by any entry, a parent
// is replaced by a non-directory, or a parent is an opaque directory.
func (r removals) removes(p string) bool {
	if r.whiteouts[p] {
		return true
	}
	if _, ok := r.replaced[p]; ok {
		return true
	}
	for q := parentPath(p); ; q = parentPath(q) {
		if r.opaque[q] || r.whiteouts[q] || r.replaced[q] {
			return true
		}
		if q == "" {
			return false
		}
	}
}

// hides reports whether the layer's whiteouts or opaque directories remove p from
// the filesystem below it: p is whited out, or a parent is whited out or opaque.
// Unlike removes it ignores ordinary replacements, which depend on entry order.
func (r removals) hides(p string) bool {
	if r.whiteouts[p] {
		return true
	}
	for q := parentPath(p); ; q = parentPath(q) {
		if r.opaque[q] || r.whiteouts[q] {
			return true
		}
		if q == "" {
			return false
		}
	}
}

// composeImage applies an image's layers in order: each layer's whiteouts
// and opaque directories remove what lower layers added, then its own files
// are added.
func composeImage(r imageRef, layers map[string]*imageLayer, keep keepFunc) imageFS {
	files := newPathTree[*imageFile]()
	fs := imageFS{ManifestDigest: r.manifestDigest, ImageID: r.imageID}
	// heads is the first bytes of every regular file of the composed
	// filesystem, kept or not, for a hardlink from a higher layer.
	heads := newPathTree[[]byte]()
	symlinks := newPathTree[string]()
	for i, ref := range r.layers {
		l, ok := layers[ref.entry]
		switch {
		case !ok:
			fs.Unread = append(fs.Unread, fmt.Sprintf("layer %d (%s) is not in the tarball", i, ref.entry))
		case l.err != nil:
			fs.Unread = append(fs.Unread, fmt.Sprintf("layer %d (%s) could not be read: %v", i, ref.entry, l.err))
		case ref.diffID != "" && l.diffID != ref.diffID:
			fs.Unread = append(fs.Unread, fmt.Sprintf("layer %d (%s) does not match the image config's diff_id", i, ref.entry))
		default:
			// A hardlink to a symbolic link of a lower layer is that link,
			// unless this layer's whiteouts remove it.
			linked := map[string]string{}
			for n, target := range l.links.m {
				if t, ok := symlinks.m[target]; ok && !l.gone.hides(target) {
					linked[n] = t
				}
			}
			applyLayer(files, heads, l, keep)
			removeLayerPaths(symlinks, l)
			for n, t := range linked {
				symlinks.put(n, t)
			}
			for n, t := range l.symlinks.m {
				symlinks.put(n, t)
			}
		}
	}
	fs.Files = files.m
	fs.Symlinks = symlinks.m
	return fs
}

// applyLayer puts one layer over the composed files and heads.
func applyLayer(files *pathTree[*imageFile], heads *pathTree[[]byte], l *imageLayer, keep keepFunc) {
	// Hardlinks name the lower filesystem as it was before this layer; a
	// target the layer removed before the link was seen is already unread.
	links := map[string]*imageFile{}
	linkHeads := map[string][]byte{}
	for name, target := range l.links.m {
		hidden := l.gone.hides(target)
		if f := resolveLowerLink(files, heads, name, target, keep, hidden); f != nil {
			links[name] = f
		}
		if h, ok := heads.m[target]; ok && !hidden {
			linkHeads[name] = h
		}
	}
	removeLayerPaths(files, l)
	removeLayerPaths(heads, l)
	for n, f := range links {
		files.put(n, f)
	}
	for n, h := range linkHeads {
		heads.put(n, h)
	}
	for n, f := range l.files.m {
		files.put(n, f)
	}
	for n, h := range l.heads.m {
		heads.put(n, h)
	}
}

// removeLayerPaths removes what a layer's whiteouts, opaque directories and
// entries hide from the filesystem below it.
func removeLayerPaths[V any](t *pathTree[V], l *imageLayer) {
	for _, d := range l.opaque {
		t.delTree(d, true)
	}
	for _, w := range l.whiteouts {
		t.delTree(w, false)
	}
	for name, tree := range l.replaced {
		if tree {
			t.delTree(name, false)
		} else {
			// A directory entry keeps what lower layers have below it.
			t.del(name)
		}
	}
}
