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

// Package imageresolution is the image-resolution attestor: for every image a
// step's Kubernetes products name by digest (a Pod's container imageIDs, a
// workload's digest-pinned images), it records what the registry serves for
// that digest. An index is recorded with every manifest it lists and each
// one's platform, so a reader that knows a container's node platform can name
// the platform manifest it ran, and a digest that is a single manifest says
// so. Nothing is guessed: bytes whose sha256 is not the digest, or that are
// not an image index or manifest, and any fetch that fails, are recorded
// unresolved with a fixed reason (docs/design/planned/platform-resolved-image-digests.md).
package imageresolution

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/aflock-ai/rookery/plugins/attestors/k8smanifest/internal/ociref"
	"github.com/invopop/jsonschema"
)

const (
	// Name is the attestor's name.
	Name = "image-resolution"
	// Type is the predicate type.
	Type = "https://aflock.ai/attestations/image-resolution/v0.1"
	// RunType: it reads the step's products.
	RunType = attestation.PostProductRunType
)

// Status values.
const (
	StatusResolved   = "resolved"
	StatusUnresolved = "unresolved"
)

// Kinds of a resolved digest.
const (
	KindIndex    = "index"
	KindManifest = "manifest"
)

// Reasons a digest is unresolved, besides ociref's fetch reasons.
const (
	ReasonNoRepository      = "no-repository"
	ReasonUnsupportedDigest = "unsupported-digest"
	ReasonDigestMismatch    = "digest-mismatch"
	ReasonNotAnImage        = "not-an-image"
	ReasonMalformed         = "malformed"
	ReasonDeadline          = "deadline"
	// ReasonNoMediaType: the bytes state no top-level mediaType. The field is
	// optional in OCI, but the kind must be stated, not inferred, so such a
	// body is left unresolved under its own reason, never called not-an-image.
	ReasonNoMediaType = "no-media-type"
	// ReasonRegistryNotAllowed: the host is not one the runner is set up to pull
	// from (registryAllowed), so nothing was fetched.
	ReasonRegistryNotAllowed = "registry-not-allowed"
)

const (
	// maxProductSize bounds a product file read for images.
	maxProductSize = 64 << 20
	// fetchTimeout bounds one digest's fetch; budget bounds the whole run, and
	// a digest not started before it is recorded unresolved (ReasonDeadline).
	fetchTimeout = 30 * time.Second
	budget       = 5 * time.Minute
)

// sha256Value is the sha256 entry of a digest set, named through the algorithm
// registry: registry digests and product digests are sha256 by the OCI spec.
var sha256Value = func() cryptoutil.DigestValue {
	dv, err := cryptoutil.DigestValueFromString("sha256")
	if err != nil {
		panic(err)
	}
	return dv
}()

var indexMediaTypes = map[string]bool{
	"application/vnd.oci.image.index.v1+json":                   true,
	"application/vnd.docker.distribution.manifest.list.v2+json": true,
}

var manifestMediaTypes = map[string]bool{
	"application/vnd.oci.image.manifest.v1+json":           true,
	"application/vnd.docker.distribution.manifest.v2+json": true,
}

// imageConfigMediaTypes are the config types of a container image. A manifest
// with any other config (a Helm chart, an artifact) is not an image a Pod runs.
var imageConfigMediaTypes = map[string]bool{
	"application/vnd.oci.image.config.v1+json":       true,
	"application/vnd.docker.container.image.v1+json": true,
}

// imageLayerMediaTypes are the layer types of a container image. A manifest
// carrying any other layer (a cosign signature, an attestation, an SBOM) is an
// artifact, whatever its config says.
var imageLayerMediaTypes = map[string]bool{
	"application/vnd.oci.image.layer.v1.tar":                       true,
	"application/vnd.oci.image.layer.v1.tar+gzip":                  true,
	"application/vnd.oci.image.layer.v1.tar+zstd":                  true,
	"application/vnd.oci.image.layer.nondistributable.v1.tar":      true,
	"application/vnd.oci.image.layer.nondistributable.v1.tar+gzip": true,
	"application/vnd.oci.image.layer.nondistributable.v1.tar+zstd": true,
	"application/vnd.docker.image.rootfs.diff.tar":                 true,
	"application/vnd.docker.image.rootfs.diff.tar.gzip":            true,
	"application/vnd.docker.image.rootfs.foreign.diff.tar.gzip":    true,
}

// Platform is an index entry's platform, as the index states it: every field
// the OCI image index defines, so two entries the index tells apart (Windows
// entries differing only by os.features) stay apart in the record.
type Platform struct {
	OS           string   `json:"os"`
	Architecture string   `json:"architecture"`
	Variant      string   `json:"variant,omitempty"`
	OSVersion    string   `json:"os.version,omitempty"`
	OSFeatures   []string `json:"os.features,omitempty"`
	// Features is the image index's reserved platform.features field, kept
	// as the index states it.
	Features []string `json:"features,omitempty"`
}

// Member is one manifest an index lists.
type Member struct {
	Digest    string    `json:"digest"`
	MediaType string    `json:"mediaType"`
	Size      *int64    `json:"size,omitempty"`
	Platform  *Platform `json:"platform,omitempty"`
}

// Image is one digest the products name, under the repository they name it in.
type Image struct {
	// Repository is host/path; "" when the runtime reported a bare digest.
	Repository string `json:"repository"`
	Digest     string `json:"digest"`
	Status     string `json:"status"`
	// Reason is set when Status is unresolved.
	Reason string `json:"reason,omitempty"`
	// Kind and MediaType are set when Status is resolved.
	Kind      string `json:"kind,omitempty"`
	MediaType string `json:"mediaType,omitempty"`
	// Manifests is every manifest an index lists, in the index's order.
	Manifests []Member `json:"manifests,omitempty"`
}

// UnreadProduct is a JSON or YAML product the attestor did not read, so the
// images it names are not in Images: the record is incomplete, never "none".
type UnreadProduct struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Attestor records the resolution of every digest-pinned image in the products.
type Attestor struct {
	Images []Image `json:"images"`
	// UnreadProducts lists every JSON or YAML product left unread (too large,
	// changed after it was measured, unreadable). Empty means every one was
	// read; anything else means Images may miss what those products name.
	UnreadProducts []UnreadProduct `json:"unreadproducts,omitempty"`
	// Registries are the only hosts it may fetch from (registryAllowed).
	Registries []string `json:"registries,omitempty"`

	resolver *ociref.Resolver
	// config is the Docker config as it stood when cilock started
	// (startConfig), the source of logins only; nil is no logins.
	config *dockerConfig
}

// startConfig is the Docker config read once, when the process starts, before
// any wrapped command runs: the build under attestation may write the file
// ($DOCKER_CONFIG is often a writable workspace directory), and a host it adds
// there must authorize nothing. The attestor never reads the file again, even
// when auto-detection attaches it after the command ran.
var startConfig = loadDockerConfig(dockerConfigPath(os.Getenv))

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
)

//go:embed detector.yaml
var detectorYAML []byte

func init() {
	detection.Register(Name, detectorYAML)
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor { return New() },
		registry.StringSliceConfigOption(
			"registry",
			"A registry host to resolve images from; no other host is contacted",
			nil,
			func(a attestation.Attestor, hosts []string) (attestation.Attestor, error) {
				ir, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("invalid attestor type: %T", a)
				}
				if err := ir.addRegistries(hosts); err != nil {
					return a, err
				}
				return ir, nil
			},
		))
}

// addRegistries records each value as its canonical host. Registries is signed
// into the predicate, so a value carrying a login, a query or a fragment (a
// token pasted into a registry URL) is refused rather than recorded, and a URL
// is reduced to its host.
func (a *Attestor) addRegistries(values []string) error {
	for _, v := range values {
		raw := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "https://"), "http://")
		if strings.ContainsAny(raw, "@?# \t") {
			// The value is not echoed: it may be the credential.
			return errors.New("registry: give a host, without a login, query or fragment")
		}
		host := normalizeHost(raw)
		if host == "" {
			return errors.New("registry: empty host")
		}
		a.Registries = append(a.Registries, host)
	}
	return nil
}

// New returns an attestor that reaches registries over http.DefaultClient
// with the logins of the Docker config as it stood when the process started.
func New() *Attestor {
	cfg := startConfig
	return &Attestor{Images: []Image{}, resolver: &ociref.Resolver{}, config: &cfg}
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(a) }

// Attest reads the products and resolves every digest they pin.
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	pins, unread := a.collect(ctx.WorkingDir(), ctx.Products())
	a.UnreadProducts = unread
	a.Images = []Image{}
	if len(pins) == 0 {
		log.Info("(attestation/image-resolution) no digest-pinned image in the products")
		return nil
	}
	var cfg dockerConfig
	if a.config != nil {
		cfg = *a.config
	}
	a.Images = a.resolveAll(ctx.Context(), pins, cfg, time.Now().Add(budget))
	return nil
}

// collect is every distinct pin in the JSON and YAML products, sorted by
// repository then digest, and every such product it could not read. A product
// is read once and used only when its bytes are the ones the product attestor
// measured.
func (a *Attestor) collect(dir string, products map[string]attestation.Product) ([]pinned, []UnreadProduct) {
	seen := map[string]pinned{}
	var unread []UnreadProduct
	for _, path := range attestation.SortedProductPaths(products) {
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".json" && ext != ".yaml" && ext != ".yml" {
			continue
		}
		content, reason := readMeasured(filepath.Join(dir, path), products[path])
		if reason != "" {
			unread = append(unread, UnreadProduct{Path: path, Reason: reason})
			continue
		}
		if !addPins(seen, path, content) {
			unread = append(unread, UnreadProduct{Path: path, Reason: UnreadUndecodable})
		}
	}
	out := make([]pinned, 0, len(seen))
	for _, p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key() < out[j].key() })
	return out, unread
}

// addPins adds every pin one product's content names to seen. It is false when
// the content does not decode to its end; the pins before the error are added.
func addPins(seen map[string]pinned, path string, content []byte) bool {
	docs, ok := docsOf(path, content)
	for _, doc := range docs {
		for _, o := range objectsOf(doc) {
			for _, img := range imagesOf(o.kind, o.obj) {
				if p, isPin := parsePinned(img); isPin {
					seen[p.key()] = p
				}
			}
		}
	}
	return ok
}

// Reasons a product is left unread.
const (
	UnreadNoDigest   = "no-sha256"
	UnreadTooLarge   = "too-large"
	UnreadChanged    = "changed-after-measured"
	UnreadUnreadable = "unreadable"
	// UnreadUndecodable is a product that is not valid JSON or YAML to its
	// end; the pins decoded before the error are still recorded.
	UnreadUndecodable = "undecodable"
)

// readMeasured reads path once and returns its bytes only when their sha256 is
// the product's recorded sha256; otherwise the reason it did not.
func readMeasured(path string, p attestation.Product) ([]byte, string) {
	want := p.Digest[sha256Value]
	if want == "" {
		return nil, UnreadNoDigest
	}
	f, err := os.OpenFile(path, productOpenFlags, 0) //nolint:gosec // G304: a product path of this step
	if err != nil {
		return nil, UnreadUnreadable
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		// Replaced after measurement by a FIFO, device or directory.
		return nil, UnreadUnreadable
	}
	content, err := io.ReadAll(io.LimitReader(f, maxProductSize+1))
	if err != nil {
		return nil, UnreadUnreadable
	}
	if len(content) > maxProductSize {
		return nil, UnreadTooLarge
	}
	sum := sha256.Sum256(content)
	if hex.EncodeToString(sum[:]) != want {
		log.Warnf("(attestation/image-resolution) %s changed after the product attestor measured it; not read", path)
		return nil, UnreadChanged
	}
	return content, ""
}

// resolveAll resolves each pin in order; once deadline passes the rest are
// recorded unresolved.
func (a *Attestor) resolveAll(ctx context.Context, pins []pinned, cfg dockerConfig, deadline time.Time) []Image {
	out := make([]Image, 0, len(pins))
	creds := map[string]*ociref.Credential{}
	for _, p := range pins {
		img := Image{Repository: p.repository, Digest: p.digest}
		switch {
		case !isSHA256(p.digest):
			img.Status, img.Reason = StatusUnresolved, ReasonUnsupportedDigest
		case p.repository == "":
			img.Status, img.Reason = StatusUnresolved, ReasonNoRepository
		case !registryAllowed(p.ref.Host, a.Registries):
			img.Status, img.Reason = StatusUnresolved, ReasonRegistryNotAllowed
		case time.Now().After(deadline):
			img.Status, img.Reason = StatusUnresolved, ReasonDeadline
		default:
			cred, ok := creds[p.ref.Host]
			if !ok {
				cred = cfg.credential(p.ref.Host)
				creds[p.ref.Host] = cred
			}
			img = a.resolve(ctx, p, cred)
		}
		if img.Status == StatusUnresolved {
			log.Infof("(attestation/image-resolution) %s unresolved: %s", p.key(), img.Reason)
		}
		out = append(out, img)
	}
	return out
}

// resolve fetches one pin and reads it.
func (a *Attestor) resolve(ctx context.Context, p pinned, cred *ociref.Credential) Image {
	img := Image{Repository: p.repository, Digest: p.digest, Status: StatusUnresolved}
	fctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	body, err := a.resolver.FetchManifest(fctx, p.ref, cred)
	if err != nil {
		var fe *ociref.FetchError
		img.Reason = ociref.ReasonRegistryError
		if errors.As(err, &fe) {
			img.Reason = fe.Reason
		}
		log.Debugf("(attestation/image-resolution) fetch %s: %v", p.key(), err)
		return img
	}
	sum := sha256.Sum256(body)
	if "sha256:"+hex.EncodeToString(sum[:]) != p.digest {
		img.Reason = ReasonDigestMismatch
		return img
	}
	kind, mediaType, members, reason := readManifest(body)
	if reason != "" {
		img.Reason = reason
		return img
	}
	img.Status, img.Kind, img.MediaType, img.Manifests = StatusResolved, kind, mediaType, members
	return img
}

// readManifest reads verified bytes as an image index or manifest. A manifest
// is an image only when it names no artifact type, its config is an image
// config and every layer is an image layer with a digest and a size (an
// empty layer list is valid; a missing one is not). The media type must be
// stated: a missed one costs a lookup, a wrong one claims the
// bytes are something they are not (the oci attestor refuses the same,
// docs/design/planned/image-manifest-subject.md §3.1).
func readManifest(body []byte) (kind, mediaType string, members []Member, reason string) {
	var m struct {
		SchemaVersion int          `json:"schemaVersion"`
		MediaType     string       `json:"mediaType"`
		ArtifactType  string       `json:"artifactType"`
		Manifests     []Member     `json:"manifests"`
		Config        *descriptor  `json:"config"`
		Layers        []descriptor `json:"layers"`
	}
	err := json.Unmarshal(body, &m)
	if err == nil && !keysCaseExact(body) {
		// Go matched a key an OCI reader would not (or kept the last of two):
		// what was decoded is not what the bytes say to a case-sensitive reader.
		return "", "", nil, ReasonMalformed
	}
	if err != nil || m.SchemaVersion != 2 || m.ArtifactType != "" {
		// An artifact (an index or manifest that names an artifactType) is not an image a Pod runs.
		return "", "", nil, ReasonNotAnImage
	}
	switch {
	case m.MediaType == "":
		return "", "", nil, ReasonNoMediaType
	case indexMediaTypes[m.MediaType]:
		if reason := indexReason(m.Manifests); reason != "" {
			return "", "", nil, reason
		}
		return KindIndex, m.MediaType, m.Manifests, ""
	case manifestMediaTypes[m.MediaType]:
		if reason := imageReason(m.Config, m.Layers); reason != "" {
			return "", "", nil, reason
		}
		return KindManifest, m.MediaType, nil, ""
	}
	return "", "", nil, ReasonNotAnImage
}

// ociFields maps each JSON tag the manifest decoders read, at any depth,
// lowercased, to its exact spelling. encoding/json matches a key to a field
// case-insensitively and keeps the last of repeated keys; an OCI reader
// matches exactly.
var ociFields = func() map[string]string {
	m := map[string]string{}
	for _, tag := range []string{"schemaVersion", "mediaType", "artifactType", "manifests", "config", "layers",
		"digest", "size", "platform", "os", "architecture", "variant", "os.version", "os.features", "features"} {
		m[strings.ToLower(tag)] = tag
	}
	return m
}()

// keysCaseExact reports whether every object in body names each key once,
// even ignoring case, and spells every decoded field exactly as its JSON tag,
// so the struct Go decoded is the one a case-sensitive reader sees. The
// contents of "annotations" are the publisher's free-form map and are not
// fields.
func keysCaseExact(body []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	return exactValue(dec, false) == nil
}

var errKeyCase = errors.New("key case")

// exactValue consumes one JSON value from dec. free marks an annotations map,
// whose keys are not checked.
func exactValue(dec *json.Decoder, free bool) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('['):
		for dec.More() {
			if err := exactValue(dec, false); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	case json.Delim('{'):
		return exactObject(dec, free)
	}
	return nil
}

// exactObject consumes an object's members after its opening brace.
func exactObject(dec *json.Decoder, free bool) error {
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := kt.(string)
		if !free && !admitKey(seen, key) {
			return errKeyCase
		}
		if err := exactValue(dec, key == "annotations"); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

// admitKey records key in seen and reports whether it is new even ignoring
// case and, when it names a decoded field, spelled exactly as that field's tag.
func admitKey(seen map[string]bool, key string) bool {
	for i := 0; i < len(key); i++ {
		if key[i] >= utf8.RuneSelf {
			// encoding/json folds some non-ASCII letters onto ASCII ones (U+017F
			// to s, U+212A to k); no OCI field name has any, so refuse rather than
			// reproduce the fold.
			return false
		}
	}
	folded := strings.ToLower(key)
	if seen[folded] {
		return false
	}
	seen[folded] = true
	tag, field := ociFields[folded]
	return !field || tag == key
}

// descriptor is an OCI content descriptor as a manifest's config or layer.
type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      *int64 `json:"size"`
}

// complete is whether d names a sha256 digest and a size.
func (d descriptor) complete() bool { return isSHA256(d.Digest) && d.Size != nil && *d.Size >= 0 }

// indexReason is why an index's member list does not make it an image index,
// or "": the list must be present, every member a full descriptor, and every
// member a manifest or an index. An index that lists anything else (a BuildKit
// registry cache lists layer blobs and its cache config) is not an image, and
// none of its descriptors may be named a manifest (Subjects).
func indexReason(manifests []Member) string {
	if manifests == nil {
		return ReasonMalformed
	}
	for _, mem := range manifests {
		if !isSHA256(mem.Digest) || mem.MediaType == "" || mem.Size == nil || *mem.Size < 0 {
			return ReasonMalformed
		}
		if !manifestMediaTypes[mem.MediaType] && !indexMediaTypes[mem.MediaType] {
			return ReasonNotAnImage
		}
	}
	return ""
}

// imageReason is why a manifest's config and layers do not make it an image,
// or "": an image config, a layers array present, and every layer an image
// layer with a digest and a size.
func imageReason(config *descriptor, layers []descriptor) string {
	if config == nil || !config.complete() {
		return ReasonMalformed
	}
	if !imageConfigMediaTypes[config.MediaType] {
		return ReasonNotAnImage
	}
	if layers == nil {
		return ReasonMalformed
	}
	for _, l := range layers {
		if !imageLayerMediaTypes[l.MediaType] {
			return ReasonNotAnImage
		}
		if !l.complete() {
			return ReasonMalformed
		}
	}
	return ""
}

// Subjects is imagemanifest:sha256:<hex> for every resolved digest and every
// manifest a resolved index lists: lookup only, so whoever holds a digest finds
// the capture that resolved it (docs/design/planned/image-manifest-subject.md §3.3).
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	out := map[string]cryptoutil.DigestSet{}
	add := func(d string) {
		h := hexOf(d)
		out[fmt.Sprintf("imagemanifest:%s", d)] = cryptoutil.DigestSet{sha256Value: h}
	}
	for _, img := range a.Images {
		if !img.resolved() {
			continue
		}
		add(img.Digest)
		for _, m := range img.Manifests {
			add(m.Digest)
		}
	}
	return out
}

func (img Image) resolved() bool { return img.Status == StatusResolved }

// hexOf is a sha256 digest's hex.
func hexOf(d string) string { return strings.TrimPrefix(d, "sha256:") }
