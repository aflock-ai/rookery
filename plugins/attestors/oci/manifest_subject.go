// Copyright 2026 The Witness Contributors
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
	"bytes"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// A registry image manifest a step wrote into its products: the bytes
// `jade pin-image-manifest` or `crane manifest` fetch. Their sha256 is the
// image digest a registry, a deploy or an admission controller reports, so
// recording them is what lets anyone holding only that digest find this
// collection.
//
// The subject this yields, imagemanifest:sha256:<hex>, is for LOOKUP ONLY
// (docs/design/planned/image-manifest-subject.md). The bytes prove the step wrote a
// file equal to a registry manifest, not that it built or pushed that image,
// so it is role about under the anchor contract (A15): no registry row, no
// Anchors() or Acceptors() output, and never a BackRef.

const (
	// maxImageManifestSize is the OCI distribution spec's manifest ceiling
	// ("registries MAY reject a manifest of any size greater than 4 MiB"):
	// a product larger than this is not a registry manifest and is not read.
	maxImageManifestSize = 4 << 20

	// maxImageManifests bounds how many subjects one collection can gain. A
	// multi-arch index plus its per-arch manifests is a handful; the rest of
	// a larger set are counted in ImageManifestsTruncated, never fatal.
	maxImageManifests = 16
)

// imageManifestMediaTypes are the four registry media types for an image
// manifest or an index of them. Anything else (a helm chart, an artifact
// manifest, a package.json) is not an image.
var imageManifestMediaTypes = map[string]bool{
	"application/vnd.oci.image.manifest.v1+json":                true,
	"application/vnd.docker.distribution.manifest.v2+json":      true,
	"application/vnd.oci.image.index.v1+json":                   false,
	"application/vnd.docker.distribution.manifest.list.v2+json": false,
}

// ImageManifest is one product file whose bytes are a registry image
// manifest or index, recorded verbatim.
type ImageManifest struct {
	// Path is the product key, as the product attestor recorded it.
	Path string `json:"path"`
	// MediaType is the mediaType the bytes declare.
	MediaType string `json:"mediatype"`
	// Digest is the sha256 of Bytes. It equals the product's recorded digest
	// and is the image (or index) digest a registry reports.
	Digest cryptoutil.DigestSet `json:"digest"`
	// Bytes are the manifest exactly as the product file held them.
	Bytes []byte `json:"bytes"`
}

// collectImageManifests records every product whose bytes are a registry
// image manifest, in sorted path order, keeping the first maxImageManifests
// and returning how many more there were.
//
// A file that parses as a manifest but no longer hashes to the digest the
// product attestor recorded is an error, not a skip: skipping would let a
// file swapped after measurement read as "no manifest here".
func collectImageManifests(ctx *attestation.AttestationContext) ([]ImageManifest, int, error) {
	products := ctx.Products()
	paths := make([]string, 0, len(products))
	for p := range products {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	sha256Key := cryptoutil.DigestValue{Hash: crypto.SHA256}
	var found []ImageManifest
	truncated := 0
	for _, p := range paths {
		raw, ok, err := readSmallProduct(ctx.ResolvePath(p))
		if err != nil {
			return nil, 0, fmt.Errorf("reading product %s: %w", p, err)
		}
		if !ok {
			continue
		}
		mediaType, ok := imageManifestMediaType(raw)
		if !ok {
			continue
		}
		digest, err := cryptoutil.CalculateDigestSetFromBytes(raw, []cryptoutil.DigestValue{sha256Key})
		if err != nil {
			return nil, 0, err
		}
		want := products[p].Digest[sha256Key]
		if want == "" || digest[sha256Key] != want {
			return nil, 0, fmt.Errorf("image manifest %s does not match its recorded product digest", p)
		}
		if len(found) == maxImageManifests {
			truncated++
			continue
		}
		found = append(found, ImageManifest{Path: p, MediaType: mediaType, Digest: digest, Bytes: raw})
	}
	return found, truncated, nil
}

// readSmallProduct returns a product file's bytes when it is a regular file
// of at most maxImageManifestSize starting with '{', and ok=false otherwise.
// It reads one snapshot through one handle; the caller hashes exactly these
// bytes.
func readSmallProduct(path string) ([]byte, bool, error) {
	// Lstat before opening: opening a FIFO a step left in its products would
	// block the attestor forever. The re-hash in the caller, not this check,
	// is what binds the bytes.
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, false, err
		}
		return nil, false, nil
	}
	f, err := os.Open(path) //nolint:gosec // G304: a product path the product attestor recorded
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxImageManifestSize {
		return nil, false, nil
	}
	var first [1]byte
	if _, err := io.ReadFull(f, first[:]); err != nil || first[0] != '{' {
		return nil, false, nil
	}
	rest, err := io.ReadAll(io.LimitReader(f, maxImageManifestSize))
	if err != nil {
		return nil, false, err
	}
	raw := append(first[:], rest...)
	if len(raw) > maxImageManifestSize {
		return nil, false, nil
	}
	return raw, true, nil
}

// imageManifestMediaType reports the declared media type when raw is one
// JSON object shaped as a registry image manifest (schemaVersion 2, a known
// image mediaType, a config digest and a layers array) or index (a
// manifests array). The mediaType is required: it is optional in the OCI
// spec, but every registry this is for writes it, and shape alone is not
// enough to sign a subject that names an image.
func imageManifestMediaType(raw []byte) (string, bool) {
	var m struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
		Config        *struct {
			Digest string `json:"digest"`
		} `json:"config"`
		Layers    *[]json.RawMessage `json:"layers"`
		Manifests *[]json.RawMessage `json:"manifests"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&m); err != nil {
		return "", false
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", false
	}
	isManifest, known := imageManifestMediaTypes[m.MediaType]
	if m.SchemaVersion != 2 || !known {
		return "", false
	}
	if isManifest {
		if m.Config == nil || m.Config.Digest == "" || m.Layers == nil || m.Manifests != nil {
			return "", false
		}
	} else if m.Manifests == nil {
		return "", false
	}
	return m.MediaType, true
}
