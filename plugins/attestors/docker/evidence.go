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
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
)

// EvidenceStatus: only StatusPresent is knowledge; every other value means UNKNOWN, never "nothing to find".
// docs/design/planned/container-build-sbom-provenance.md
type EvidenceStatus string

const (
	StatusPresent     EvidenceStatus = "present"     // every image in the index has a statement naming that image
	StatusAbsent      EvidenceStatus = "absent"      // layout read; some image has no such attestation
	StatusUnreadable  EvidenceStatus = "unreadable"  // found, but missing, over the cap, hash-mismatched or unparseable
	StatusMismatch    EvidenceStatus = "mismatch"    // a statement does not name the image it hangs off, or is ambiguous
	StatusUnavailable EvidenceStatus = "unavailable" // no layout product: nothing was looked at
)

const (
	ModeUnknown = "unknown"

	refTypeAnnotation   = "vnd.docker.reference.type"
	refDigestAnnotation = "vnd.docker.reference.digest"
	predicateAnnotation = "in-toto.io/predicate-type"
	attestationManifest = "attestation-manifest"
	inTotoMediaType     = "application/vnd.in-toto+json"
	spdxPredicate       = "https://spdx.dev/Document"
)

var maxStatementBytes int64 = 64 << 20

type EvidenceItem struct {
	Status          EvidenceStatus `json:"status"`
	StatementSHA256 []string       `json:"statementsha256,omitempty"` // only when present
	SubjectSHA256   []string       `json:"subjectsha256,omitempty"`   // image manifests covered, only when present
	Mode            string         `json:"mode,omitempty"`            // provenance only
	Reason          string         `json:"reason,omitempty"`          // why it is not present, when it is unreadable or a mismatch
}

func (e EvidenceItem) Known() bool { return e.Status == StatusPresent }

type Evidence struct {
	Source     string       `json:"source"` // "oci-layout" or "none"
	SBOM       EvidenceItem `json:"sbom"`
	Provenance EvidenceItem `json:"provenance"`
}

func uniform(source string, s EvidenceStatus) Evidence { return uniformWhy(source, s, "") }

func uniformWhy(source string, s EvidenceStatus, why string) Evidence {
	return Evidence{Source: source, SBOM: EvidenceItem{Status: s, Reason: why}, Provenance: EvidenceItem{Status: s, Mode: ModeUnknown, Reason: why}}
}

// collectEvidence finds the SBOM and provenance of the image index named by digest (hex) in the run's OCI layout
// products; present only for what it could tie to that digest.
func collectEvidence(ctx *attestation.AttestationContext, digest string) Evidence {
	if !isSHA256Hex(digest) { // an empty or malformed digest would otherwise equal an empty one in the layout
		return uniformWhy("none", StatusUnreadable, "built digest is not 64 lower-case hex")
	}
	products := ctx.Products()
	sawOther := false
	for _, p := range attestation.SortedProductPaths(products) {
		if !strings.HasSuffix(p, ".tar") && products[p].MimeType != "application/x-tar" {
			continue
		}
		l, err := readLayoutTar(ctx.ResolvePath(p))
		if err != nil {
			continue
		}
		if !l.holds(digest) { // G2
			sawOther = true
			continue
		}
		return l.evidence(digest)
	}
	if sawOther {
		return uniformWhy("oci-layout", StatusMismatch, "no layout product holds the built digest")
	}
	return uniform("none", StatusUnavailable)
}

// statementTypes are the in-toto Statement versions BuildKit emits and verifiers accept.
var statementTypes = []string{"https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1"}

type subject struct {
	Digest map[string]string `json:"digest"`
}

type statement struct {
	Type          string          `json:"_type"`
	PredicateType string          `json:"predicateType"`
	Subject       []subject       `json:"subject"`
	Predicate     json.RawMessage `json:"predicate"`
}

// kindAcc: mismatch and unreadable hold the first reason, "" when that did not happen.
type kindAcc struct {
	byRef                map[string]string // image manifest hex -> statement digest
	mismatch, unreadable string
}

func (k *kindAcc) unread(why string) {
	if k.unreadable == "" {
		k.unreadable = why
	}
}

func (k *kindAcc) mismatched(why string) {
	if k.mismatch == "" {
		k.mismatch = why
	}
}

func (l *layout) evidence(digest string) Evidence {
	idx, ok := l.doc("sha256:" + digest) // doc takes a prefixed digest; collectEvidence passes bare hex
	if !ok {
		return uniformWhy("oci-layout", StatusUnreadable, "the image index blob is missing or unparseable")
	}
	images := map[string]bool{}
	var atts []descriptor
	for _, d := range idx.Manifests {
		if d.Annotations[refTypeAnnotation] == attestationManifest {
			atts = append(atts, d)
		} else if h, ok := sha256Hex(d.Digest); ok {
			images[h] = true
		} else { // an image we cannot name cannot be covered
			return uniformWhy("oci-layout", StatusUnreadable, "index holds a descriptor without a sha256 digest")
		}
	}
	sbom, prov := &kindAcc{byRef: map[string]string{}}, &kindAcc{byRef: map[string]string{}}
	for _, a := range atts {
		ref, refOK := sha256Hex(a.Annotations[refDigestAnnotation])
		m, ok := l.doc(a.Digest)
		if !refOK || !ok { // cannot tell which image or which kinds it carried
			why := "attestation manifest has no valid sha256 reference digest"
			if refOK {
				why = "attestation manifest is missing or unparseable"
			}
			sbom.unread(why)
			prov.unread(why)
			continue
		}
		for _, ly := range m.Layers {
			pt := ly.Annotations[predicateAnnotation]
			acc := map[bool]*kindAcc{true: sbom, false: prov}[pt == spdxPredicate]
			if ly.MediaType != inTotoMediaType || (pt != spdxPredicate && !strings.HasPrefix(pt, "https://slsa.dev/provenance/")) {
				continue
			}
			acc.add(l, ref, images[ref], pt, ly.Digest)
		}
	}
	ev := Evidence{Source: "oci-layout", SBOM: sbom.finish(images), Provenance: prov.finish(images)}
	ev.Provenance.Mode = ModeUnknown // PR 2b reads max/min from the statement (G4)
	return ev
}

func (k *kindAcc) add(l *layout, ref string, refIsImage bool, pt, digest string) {
	h, hOK := sha256Hex(digest)
	raw, ok := l.blobs[h]
	if !hOK || !ok || int64(len(raw)) > maxStatementBytes { // G5 dropped it, or it was never held; G6 cap
		k.unread("statement blob missing, hash-mismatched or over the cap")
		return
	}
	var s statement
	if json.Unmarshal(raw, &s) != nil || !slices.Contains(statementTypes, s.Type) || !isJSONObject(s.Predicate) || len(s.Subject) == 0 {
		k.unread("not an in-toto Statement with a subject and a predicate object")
		return
	}
	named, readable := namesSubject(s.Subject, ref) // G1: the statement must name the image manifest it hangs off
	if !readable {
		k.unread("statement subject has no valid sha256 digest")
		return
	}
	if !refIsImage || s.PredicateType != pt || !named {
		k.mismatched("statement does not name the image manifest it hangs off")
		return
	}
	if prev, dup := k.byRef[ref]; dup && prev != h { // G7
		k.mismatched("two different statements claim one image")
		return
	}
	k.byRef[ref] = h
}

// namesSubject reports whether any subject is ref. readable is false if any subject lacks a valid sha256 digest: a
// subject we cannot read must not pass as one we can.
func namesSubject(subs []subject, ref string) (named, readable bool) {
	for _, sub := range subs {
		if !isSHA256Hex(sub.Digest["sha256"]) {
			return false, false
		}
		named = named || sub.Digest["sha256"] == ref
	}
	return named, true
}

func isJSONObject(raw json.RawMessage) bool { return len(raw) > 0 && raw[0] == '{' }

func (k *kindAcc) finish(images map[string]bool) EvidenceItem {
	switch {
	case k.mismatch != "":
		return EvidenceItem{Status: StatusMismatch, Reason: k.mismatch}
	case k.unreadable != "":
		return EvidenceItem{Status: StatusUnreadable, Reason: k.unreadable}
	case len(k.byRef) == 0 || len(k.byRef) != len(images):
		return EvidenceItem{Status: StatusAbsent}
	}
	it := EvidenceItem{Status: StatusPresent}
	for ref, sd := range k.byRef {
		it.SubjectSHA256, it.StatementSHA256 = append(it.SubjectSHA256, ref), append(it.StatementSHA256, sd)
	}
	slices.Sort(it.SubjectSHA256)
	slices.Sort(it.StatementSHA256)
	return it
}

const (
	blobPrefix       = "blobs/sha256/"
	maxManifestBytes = 8 << 20   // index.json, indexes, manifests
	maxBlobBudget    = 512 << 20 // all JSON blobs held in memory for one tar
)

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Annotations map[string]string `json:"annotations"`
}

// ociDoc is the part of an OCI index or manifest this reads. Layers is non-empty only for a manifest.
type ociDoc struct {
	Manifests []descriptor `json:"manifests"`
	Layers    []descriptor `json:"layers"`
}

// layout is an OCI image-layout tar (buildx --output type=oci,dest=): the root index and every small JSON blob, each
// kept only if its bytes hash to the name it is filed under. Layers are never read (not '{', or over the cap).
type layout struct {
	root  ociDoc
	blobs map[string][]byte
}

var errNotLayout = errors.New("not an OCI image layout")

// sha256Hex returns the hex of a "sha256:<64 lower-case hex>" digest; anything else, an empty string included, is not one.
func sha256Hex(digest string) (string, bool) {
	h, ok := strings.CutPrefix(digest, "sha256:")
	return h, ok && isSHA256Hex(h)
}

func isSHA256Hex(s string) bool { return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == "" }

func readLayoutTar(file string) (*layout, error) {
	f, err := os.Open(file) //nolint:gosec // G304: product path from the attestation context
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	l, haveRoot, used := &layout{blobs: map[string][]byte{}}, false, int64(0)
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errNotLayout
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		switch {
		case name == "index.json":
			raw, err := io.ReadAll(io.LimitReader(tr, maxManifestBytes+1))
			if err != nil || len(raw) > maxManifestBytes || json.Unmarshal(raw, &l.root) != nil {
				return nil, errNotLayout
			}
			haveRoot = true
		case strings.HasPrefix(name, blobPrefix) && isSHA256Hex(name[len(blobPrefix):]):
			used += l.addBlob(tr, h.Size, name[len(blobPrefix):], used)
		}
	}
	if !haveRoot {
		return nil, errNotLayout
	}
	return l, nil
}

// addBlob keeps a small JSON blob whose bytes hash to its name; it returns the bytes now held.
func (l *layout) addBlob(r io.Reader, size int64, name string, used int64) int64 {
	if size > max(int64(maxManifestBytes), maxStatementBytes) {
		return 0
	}
	br := bufio.NewReader(r)
	if first, err := br.Peek(1); err != nil || first[0] != '{' {
		return 0
	}
	raw, err := io.ReadAll(io.LimitReader(br, size+1))
	sum := sha256.Sum256(raw)
	if err != nil || int64(len(raw)) != size || hex.EncodeToString(sum[:]) != name || used+size > maxBlobBudget {
		return 0 // the bytes are not what the name says: the blob does not exist for us
	}
	l.blobs[name] = raw
	return size
}

func (l *layout) holds(digest string) bool {
	return slices.ContainsFunc(l.root.Manifests, func(d descriptor) bool { h, ok := sha256Hex(d.Digest); return ok && h == digest })
}

func (l *layout) doc(digest string) (ociDoc, bool) {
	var d ociDoc
	h, hOK := sha256Hex(digest)
	raw, ok := l.blobs[h]
	return d, hOK && ok && json.Unmarshal(raw, &d) == nil
}
