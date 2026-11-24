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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// The layout cosign attest writes (cosign v3.1.2 pkg/oci/empty/empty.go,
// pkg/oci/static/signature.go, cmd/cosign/cli/attest/attest.go): an OCI image
// tagged sha256-<hex>.att whose layers are DSSE envelopes.
const (
	dsseLayerType       = types.MediaType("application/vnd.dsse.envelope.v1+json")
	cosignSigAnnotation = "dev.cosignproject.cosign/signature"
	predicateAnnotation = "predicateType"
	layersKey           = "layers"
)

// maxAttLayers bounds the .att image attach reads: a little above
// maxReferrers, so a tag that concurrent writers pushed past the cap can still
// be shrunk by --replace.
const maxAttLayers = 2 * maxReferrers

// ErrConcurrentAttach marks a cosign-att write that saw the tag change under
// it. The tag is read-modify-write, so another writer may have erased this
// one's layer or been erased by it. Re-run: a fresh read keeps both.
var ErrConcurrentAttach = errors.New("concurrent attach detected; re-run")

// AttTag is the cosign attestation tag of d, sha256-<hex>.att.
func AttTag(d name.Digest) name.Tag { return attTag(d) }

// attTag is the cosign attestation tag of d.
func attTag(d name.Digest) name.Tag {
	return d.Context().Tag(strings.Replace(d.DigestStr(), ":", "-", 1) + ".att")
}

// attImage is the .att image as read: the manifest digest the tag named (zero
// when there was no tag), its layer descriptors as written, and their
// diff_ids.
type attImage struct {
	digest  v1.Hash
	layers  []json.RawMessage
	descs   []v1.Descriptor
	diffIDs []v1.Hash
}

// readAtt reads d's .att tag. A missing tag is an empty image.
func readAtt(d name.Digest, reg Registry) (attImage, error) {
	desc, err := remote.Get(attTag(d), reg.opts()...)
	var terr *transport.Error
	if errors.As(err, &terr) && terr.StatusCode == http.StatusNotFound {
		return attImage{}, nil
	}
	if err != nil {
		return attImage{}, fmt.Errorf("read %s: %w", attTag(d), err)
	}
	var m struct {
		Config v1.Descriptor     `json:"config"`
		Layers []json.RawMessage `json:"layers"`
	}
	if err := json.Unmarshal(desc.Manifest, &m); err != nil {
		return attImage{}, fmt.Errorf("%s: %w", attTag(d), err)
	}
	if len(m.Layers) > maxAttLayers {
		return attImage{}, fmt.Errorf("%w: %s has %d layers, more than the %d cilock reads", errOverCap, attTag(d), len(m.Layers), maxAttLayers)
	}
	img, err := desc.Image()
	if err != nil {
		return attImage{}, err
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return attImage{}, fmt.Errorf("%s config: %w", attTag(d), err)
	}
	if len(cfg.RootFS.DiffIDs) != len(m.Layers) {
		return attImage{}, fmt.Errorf("%s: %d layers but %d diff_ids", attTag(d), len(m.Layers), len(cfg.RootFS.DiffIDs))
	}
	a := attImage{digest: desc.Digest, layers: m.Layers, diffIDs: cfg.RootFS.DiffIDs}
	for _, raw := range m.Layers {
		var ld v1.Descriptor
		if err := json.Unmarshal(raw, &ld); err != nil {
			return attImage{}, err
		}
		a.descs = append(a.descs, ld)
	}
	return a, nil
}

// layerEnvelope reads one DSSE layer of the .att image, under the bundle cap.
// ok is false for a layer that is not a DSSE envelope.
func layerEnvelope(d name.Digest, ld v1.Descriptor, reg Registry) (env dsse.Envelope, ok bool, err error) {
	if ld.MediaType != dsseLayerType {
		return dsse.Envelope{}, false, nil
	}
	if ld.Size > maxBundleBytes {
		return dsse.Envelope{}, false, fmt.Errorf("layer %s is %d bytes, over the cap of %d", ld.Digest, ld.Size, maxBundleBytes)
	}
	l, err := remote.Layer(d.Context().Digest(ld.Digest.String()), reg.opts()...)
	if err != nil {
		return dsse.Envelope{}, false, err
	}
	rc, err := l.Compressed() // verifies the digest as it reads
	if err != nil {
		return dsse.Envelope{}, false, err
	}
	defer func() { _ = rc.Close() }()
	raw, err := io.ReadAll(io.LimitReader(rc, maxBundleBytes+1))
	if err != nil {
		return dsse.Envelope{}, false, err
	}
	if int64(len(raw)) != ld.Size {
		return dsse.Envelope{}, false, fmt.Errorf("layer %s is %d bytes, its descriptor says %d", ld.Digest, len(raw), ld.Size)
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return dsse.Envelope{}, false, nil //nolint:nilerr // not an envelope cilock can read: not ours
	}
	return env, true, nil
}

// FetchCosignAtt returns the envelopes in d's .att tag whose statement names d
// and, when predicateType is set, has that type. A layer that is not an
// envelope is skipped; one about another image stops the fetch, as Fetch does.
func FetchCosignAtt(d name.Digest, predicateType string, reg Registry) ([]dsse.Envelope, error) {
	a, err := readAtt(d, reg)
	if err != nil {
		return nil, err
	}
	var out []dsse.Envelope
	for _, ld := range a.descs {
		env, ok, err := layerEnvelope(d, ld, reg)
		if err != nil {
			return nil, fmt.Errorf("%s layer %s: %w", attTag(d), ld.Digest, err)
		}
		if !ok {
			continue
		}
		pt, err := checkEnvelope(env, d)
		if err != nil {
			return nil, fmt.Errorf("%s layer %s: %w", attTag(d), ld.Digest, err)
		}
		if predicateType == "" || pt == predicateType {
			out = append(out, env)
		}
	}
	return out, nil
}

// beforeAttPut and afterAttPut let a test stand in a concurrent writer.
var beforeAttPut, afterAttPut = func() {}, func() {}

// AttachCosignAtt writes raw, a DSSE envelope file, byte for byte as a layer
// of d's .att tag, keeping every layer already there. With replace it drops,
// in the same write, the VSAs whose signed timeVerified is strictly before
// raw's (docs/design/cilock-oci-attach.md, 8d.4). It returns the digest of
// the .att manifest it wrote, or found already holding raw.
//
// The tag is read-modify-write and OCI has no conditional PUT, so this route
// is safe only with one writer per image at a time. A change to the tag it can
// see, between its read and its write or after its write, ends in
// ErrConcurrentAttach rather than a silent lost update.
func AttachCosignAtt(d name.Digest, raw []byte, replace bool, reg Registry) (v1.Hash, error) {
	predicateType, mine, err := attPrepare(d, raw, replace)
	if err != nil {
		return v1.Hash{}, err
	}
	if _, err := remote.Head(d, reg.opts()...); err != nil {
		return v1.Hash{}, fmt.Errorf("image %s: %w", d, err)
	}
	before, err := readAtt(d, reg)
	if err != nil {
		return v1.Hash{}, err
	}
	layer := blob(raw, dsseLayerType)
	keep, newer, unread := attKeep(d, before, layer.digest, mine, predicateType, replace, reg)
	if newer {
		return v1.Hash{}, fmt.Errorf("%w: %s already holds a VSA signed after this one", ErrStaleVerdict, attTag(d))
	}
	// With no trust nothing unread could have been a newer verdict that
	// refuses this one (refuseStale says why), so it refuses nothing either.
	if unread != nil && !reg.Trust.Empty() && rawMayAdmit(raw) {
		return v1.Hash{}, unread
	}
	// Only a DSSE layer is read back as an envelope, so the same bytes under
	// another media type are not this attestation.
	present := containsLayer(before.descs, layer.digest, dsseLayerType)
	if present && len(keep) == len(before.descs) {
		return before.digest, nil // already there and nothing to drop
	}
	if !present && len(before.descs) >= maxReferrers && !replace {
		return v1.Hash{}, fmt.Errorf("%s already has %d layers, the cap (--replace is still accepted)", attTag(d), len(before.descs))
	}
	// A replace that removes too little must still leave a tag readAtt
	// reads, or every later fetch and replace of it fails.
	if n := len(keep) + boolInt(!present); n > maxAttLayers {
		return v1.Hash{}, fmt.Errorf("%s would have %d layers, over the read cap of %d: --replace found too few superseded VSAs to remove", attTag(d), n, maxAttLayers)
	}
	m, cfg, err := attManifest(before, keep, layer, predicateType, present)
	if err != nil {
		return v1.Hash{}, err
	}
	return attWrite(d, before.digest, m, cfg, layer, reg)
}

// attPrepare checks raw against d and, with replace, reads the signed time
// it orders by.
func attPrepare(d name.Digest, raw []byte, replace bool) (string, verdictTime, error) {
	var env dsse.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", verdictTime{}, fmt.Errorf("not a DSSE envelope: %w", err)
	}
	predicateType, err := checkEnvelope(env, d)
	if err != nil {
		return "", verdictTime{}, err
	}
	if int64(len(raw)) > maxBundleBytes {
		return "", verdictTime{}, fmt.Errorf("envelope is %d bytes, over the cap of %d that fetch reads", len(raw), maxBundleBytes)
	}
	if !replace {
		return predicateType, verdictTime{}, nil
	}
	mine, err := mineTime(env, predicateType)
	if err != nil {
		return "", verdictTime{}, err
	}
	return predicateType, mine, nil
}

// attWrite uploads the blobs and PUTs manifest m on d's .att tag, which must
// still name read, and checks afterwards that it names m.
func attWrite(d name.Digest, read v1.Hash, m []byte, cfg, layer blobInfo, reg Registry) (v1.Hash, error) {
	h, _, err := v1.SHA256(bytes.NewReader(m))
	if err != nil {
		return v1.Hash{}, err
	}
	for _, x := range []blobInfo{cfg, layer} {
		if err := remote.WriteLayer(d.Context(), static.NewLayer(x.b, x.mt), reg.opts()...); err != nil {
			return v1.Hash{}, fmt.Errorf("%w: upload to %s: %w", ErrNotConfirmed, d.Context(), err)
		}
	}
	beforeAttPut()
	if err := sameTag(d, read, reg); err != nil {
		return v1.Hash{}, err
	}
	if err := remote.Put(attTag(d), rawManifest{m}, reg.opts()...); err != nil {
		return v1.Hash{}, fmt.Errorf("%w: the write of %s failed and may still land: %w", ErrNotConfirmed, attTag(d), err)
	}
	afterAttPut()
	if err := sameTag(d, h, reg); err != nil {
		return v1.Hash{}, err
	}
	return h, nil
}

// attKeep is the indexes of before's layers that the new image keeps: all of
// them, except, with replace, the VSAs about d of predicateType that mine
// supersedes. A layer it cannot read or order stays. With replace, newer
// reports a VSA reg.Trust vouches for that supersedes mine (8c rule 6), and
// unread the first layer it could not read, which may be such a VSA.
func attKeep(d name.Digest, before attImage, mineDigest v1.Hash, mine verdictTime, predicateType string, replace bool, reg Registry) (keep []int, newer bool, unread error) {
	for i, ld := range before.descs {
		if !replace || ld.Digest == mineDigest {
			keep = append(keep, i)
			continue
		}
		drop, isNewer, err := attLayer(d, ld, mine, predicateType, reg)
		if err != nil && unread == nil {
			unread = fmt.Errorf("%w: %s layer %s: %w", ErrUnreadNewer, attTag(d), ld.Digest, err)
		}
		if !drop {
			keep = append(keep, i)
		}
		newer = newer || isNewer
	}
	return keep, newer, unread
}

// attLayer classifies one .att layer for a replace by mine: drop when mine
// supersedes it, newer when it is a VSA reg.Trust vouches for that supersedes
// mine, and err when it could not be read at all.
func attLayer(d name.Digest, ld v1.Descriptor, mine verdictTime, predicateType string, reg Registry) (drop, newer bool, err error) {
	env, ok, err := layerEnvelope(d, ld, reg)
	if err != nil || !ok {
		return false, false, err
	}
	pt, cerr := checkEnvelope(env, d)
	if cerr != nil || pt != predicateType {
		return false, false, nil //nolint:nilerr // a statement not about d, or of another type, is not ours to order
	}
	t, terr := signedTime(env, pt)
	if terr != nil {
		return false, false, nil //nolint:nilerr // a VSA with no time to order by orders nothing and stays
	}
	return mine.supersedes(t), t.supersedes(mine) && reg.Trust.Vouches(env), nil
}

// attManifest builds the new .att manifest and config: the kept layers'
// descriptors exactly as they were written, then raw's layer unless it is
// already among them. The bytes are deterministic, so a retried write of the
// same set is the same digest.
func attManifest(before attImage, keep []int, layer blobInfo, predicateType string, present bool) ([]byte, blobInfo, error) {
	layers := make([]json.RawMessage, 0, len(keep)+1)
	diffIDs := make([]v1.Hash, 0, len(keep)+1)
	for _, i := range keep {
		layers = append(layers, before.layers[i])
		diffIDs = append(diffIDs, before.diffIDs[i])
	}
	if !present {
		ld, err := json.Marshal(v1.Descriptor{
			MediaType: dsseLayerType, Digest: layer.digest, Size: layer.size,
			Annotations: map[string]string{cosignSigAnnotation: "", predicateAnnotation: predicateType},
		})
		if err != nil {
			return nil, blobInfo{}, err
		}
		layers = append(layers, ld)
		diffIDs = append(diffIDs, layer.digest) // uncompressed: diff_id is the digest
	}
	cb, err := json.Marshal(v1.ConfigFile{RootFS: v1.RootFS{Type: layersKey, DiffIDs: diffIDs}})
	if err != nil {
		return nil, blobInfo{}, err
	}
	cfg := blob(cb, types.OCIConfigJSON)
	m, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     types.OCIManifestSchema1,
		"config":        v1.Descriptor{MediaType: types.OCIConfigJSON, Digest: cfg.digest, Size: cfg.size},
		layersKey:       layers,
	})
	return m, cfg, err
}

// sameTag checks that d's .att tag names want (zero: no tag).
func sameTag(d name.Digest, want v1.Hash, reg Registry) error {
	desc, err := remote.Head(attTag(d), reg.opts()...)
	var terr *transport.Error
	switch {
	case errors.As(err, &terr) && terr.StatusCode == http.StatusNotFound:
		if want == (v1.Hash{}) {
			return nil
		}
		return fmt.Errorf("%w: %w: %s is gone, it should name %s", ErrNotConfirmed, ErrConcurrentAttach, attTag(d), want)
	case err != nil:
		return fmt.Errorf("%w: read back %s: %w", ErrNotConfirmed, attTag(d), err)
	case desc.Digest != want:
		return fmt.Errorf("%w: %w: %s names %s, expected %s", ErrNotConfirmed, ErrConcurrentAttach, attTag(d), desc.Digest, want)
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// rawMayAdmit is MayAdmit for an envelope file attPrepare already parsed.
func rawMayAdmit(raw []byte) bool {
	var env dsse.Envelope
	return json.Unmarshal(raw, &env) != nil || MayAdmit(env)
}

func containsLayer(ds []v1.Descriptor, h v1.Hash, mt types.MediaType) bool {
	for _, d := range ds {
		if d.Digest == h && d.MediaType == mt {
			return true
		}
	}
	return false
}
