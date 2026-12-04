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

// Package ociattach attaches cilock envelopes to an OCI image as Sigstore
// bundle referrers and reads them back. Design:
// docs/design/cilock-oci-attach.md, §2 and §8a.
package ociattach

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aflock-ai/rookery/attestation/credguard"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const (
	intotoPayloadType = "application/vnd.in-toto+json"
	emptyConfigType   = types.MediaType("application/vnd.oci.empty.v1+json")
	// Cap on registry input (§5): referrers per subject that fetch reads and
	// that a plain attach adds to. The listing itself is not refused for its
	// length: --replace must be able to read a list that concurrent writers
	// pushed past the cap, or nothing could ever shrink it again. ggcr bounds
	// the listing's bytes (remote/referrers.go, manifestLimit).
	maxReferrers = 256
)

// maxBundleBytes caps one bundle, on attach and on fetch (§5). A variable so a
// test can lower it.
var maxBundleBytes int64 = 64 << 20

var emptyConfig = []byte("{}")

// Statement is the part of an in-toto statement attach and fetch read.
type statement struct {
	PredicateType string `json:"predicateType"`
	Subject       []struct {
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
}

// ParseDigestRef accepts only a reference pinned by digest (§2.1). A tag,
// when present next to the digest, is dropped and never resolved.
func ParseDigestRef(ref string) (name.Digest, error) {
	if !strings.Contains(ref, "@sha256:") {
		return name.Digest{}, fmt.Errorf("%q is not pinned by digest; attach and fetch take <repo>@sha256:<hex> (find it with `crane digest %s`)", ref, ref)
	}
	d, err := name.NewDigest(ref)
	if err != nil {
		return name.Digest{}, err
	}
	return d.Context().Digest(d.DigestStr()), nil
}

// checkEnvelope enforces §2.2: in-toto DSSE, signed, and a statement whose
// subject names the image digest. It returns the statement's predicate type.
func checkEnvelope(env dsse.Envelope, d name.Digest) (string, error) {
	if env.PayloadType != intotoPayloadType {
		return "", fmt.Errorf("payloadType %q is not %s", env.PayloadType, intotoPayloadType)
	}
	if len(env.Signatures) == 0 {
		return "", errors.New("envelope has no signatures")
	}
	var st statement
	if err := json.Unmarshal(env.Payload, &st); err != nil {
		return "", fmt.Errorf("payload is not an in-toto statement: %w", err)
	}
	if st.PredicateType == "" {
		return "", errors.New("statement has no predicateType")
	}
	want := strings.TrimPrefix(d.DigestStr(), "sha256:")
	var seen []string
	for _, s := range st.Subject {
		if s.Digest["sha256"] == want {
			return st.PredicateType, nil
		}
		seen = append(seen, "sha256:"+s.Digest["sha256"])
	}
	return "", fmt.Errorf("statement does not name %s as a subject; its subjects are %v", d.DigestStr(), seen)
}

type rawManifest struct{ b []byte }

func (r rawManifest) RawManifest() ([]byte, error)        { return r.b, nil }
func (r rawManifest) MediaType() (types.MediaType, error) { return types.OCIManifestSchema1, nil }

// Registry is how ociattach reaches a registry. Transport carries any custom
// CA trust or mTLS (nil means remote.DefaultTransport) and is used for every
// request, the referrers listing included, which wraps it to read headers.
// Options holds the rest: auth, context, user agent. A remote.WithTransport
// in Options is overridden by Transport on every request alike.
type Registry struct {
	Transport http.RoundTripper
	Options   []remote.Option
	// Trust is what --replace trusts to call an attached VSA newer (8c rule 6).
	Trust ReplaceTrust
}

// transport is the one transport every registry request goes through, and it
// is always behind credguard.Wrap: ggcr speaks http to a registry on a
// private-range or .local address (name.Registry.Scheme), and neither
// remote.DefaultTransport nor a caller's Transport is cilock's guarded
// http.DefaultTransport, so without it a keychain credential went out in
// clear (#25004).
func (r Registry) transport() http.RoundTripper {
	if r.Transport != nil {
		return credguard.Wrap(r.Transport)
	}
	return credguard.Wrap(remote.DefaultTransport)
}

// RemoteOptions is the option list for a go-containerregistry call outside
// this package, so it reaches the registry through the same guarded
// transport.
func (r Registry) RemoteOptions() []remote.Option { return r.opts() }

func (r Registry) opts() []remote.Option {
	return append(append([]remote.Option{}, r.Options...), remote.WithTransport(r.transport()))
}

// Attach writes env as one bundle referrer of d and confirms the registry
// lists it. Design: docs/design/cilock-oci-attach.md, section 8c.
//
// Attach never takes anything away on its own account. A write that errors
// may still land, and a read-back that fails does not show whether it did, so
// the only safe answer to either is to leave the manifest where it is and say
// the attach is unconfirmed. Kyverno denies an image when any attached VSA
// fails its conditions, so a stray FAILED can only make the image harder to
// admit, whereas deleting it can make the image easier to admit than its
// latest verdict allows.
//
// With replace, once the new referrer is observed listed it deletes the VSAs
// of the same predicate type whose signed timeVerified is strictly older than
// its own, and no others. That is the only deletion cilock makes. It orders by
// signed time, never by when an attach happened to run, so a slow job holding
// an old PASSED cannot remove a newer FAILED, and no interleaving of
// concurrent attaches, timeouts or late commits can remove a verdict that has
// not been superseded by a newer one that is listed. A prune that cannot
// finish returns a *PruneError next to the digest.
func Attach(d name.Digest, env dsse.Envelope, replace bool, reg Registry) (v1.Hash, error) {
	return AttachWith(d, env, replace, reg, ocibundle.Options{})
}

// AttachWith is Attach, converting the envelope with opts (a trust bundle
// that lets a chain the verifier holds be left out of the bundle).
func AttachWith(d name.Digest, env dsse.Envelope, replace bool, reg Registry, opts ocibundle.Options) (v1.Hash, error) {
	r, predicateType, err := prepare(d, env, reg, opts)
	if err != nil {
		return v1.Hash{}, err
	}
	var mine verdictTime
	if replace {
		if mine, err = mineTime(env, predicateType); err != nil {
			return v1.Hash{}, err
		}
	}
	// Refuse before writing anything, so a refusal leaves the image as it was.
	if err := admit(d, r.digest, replace, reg); err != nil {
		return v1.Hash{}, err
	}
	if replace {
		if err := refuseStale(d, r.digest, mine, predicateType, MayAdmit(env), reg); err != nil {
			return v1.Hash{}, err
		}
	}
	h, err := r.write(d, reg)
	if err != nil {
		return v1.Hash{}, fmt.Errorf("%w: the write of %s failed and may still land; it is left alone: %w", ErrNotConfirmed, r.digest, err)
	}
	listed, err := settledReferrers(d, func(l []v1.Descriptor) bool { return containsDigest(l, h) }, reg)
	if err != nil {
		return v1.Hash{}, fmt.Errorf("%w: %s was written but the read-back failed, and it is left in place: %w", ErrNotConfirmed, h, err)
	}
	if !containsDigest(listed, h) {
		return v1.Hash{}, fmt.Errorf("%w: wrote %s but the registry does not list it as a referrer of %s (a newer --replace may have superseded it); it is left in place", ErrNotConfirmed, h, d.DigestStr())
	}
	if !replace {
		return h, nil
	}
	return h, prune(d, h, mine, predicateType, listed, reg)
}

// ErrNotConfirmed marks an attach that did not see its referrer listed. The
// referrer may exist or may yet appear; cilock never removes it. A caller
// must not treat the image as re-verified.
var ErrNotConfirmed = errors.New("attestation not confirmed attached")

// ErrStaleVerdict marks a --replace whose VSA is older than one the image
// already holds. --replace means "this is the current verdict", and it is
// not, so nothing is written: the newer verdict stays the only one of its
// type a reader that takes any match would find.
var ErrStaleVerdict = errors.New("--replace: a newer verdict is already attached; this one is stale and was not written")

// ErrUnreadNewer marks a --replace that could not read an attached referrer,
// so could not tell whether it holds a newer verdict. Nothing is written: the
// unread one may be a newer FAILED this verdict must not sit beside.
var ErrUnreadNewer = errors.New("--replace: an attached verdict could not be read to tell whether it is newer; nothing was written")

// refuseStale fails when a listed referrer of d, other than own, is a VSA of
// predicateType that reg.Trust vouches for and that supersedes mine (8c rule
// 6). When this verdict may admit (MayAdmit), a listed referrer it cannot
// read fails it too, a manifest that 404s included: that one may be the newer
// FAILED, not yet replicated to the replica that answered. One that reads but
// is not a bundle, not about d, not of this type, or not vouched for has no
// say in the order. A concurrent newer write that lands after this check is
// kept by prune, so the image then holds both and Kyverno denies on the newer
// one if it fails.
//
// With no trust (reg.Trust.Empty), no referrer can supersede mine however it
// reads, so an unreadable one is no reason to refuse either. Refusing then
// failed the newest of overlapping --replace runs whenever an older run
// deleted a referrer between this listing and its fetch (the 404 above), and
// the newest verdict was never written.
func refuseStale(d name.Digest, own v1.Hash, mine verdictTime, predicateType string, mayAdmit bool, reg Registry) error {
	if reg.Trust.Empty() {
		return nil
	}
	listed, _, err := listReferrers(d, reg) // uncapped, as admit reads it: a replace past the cap must still run
	if err != nil {
		return err
	}
	for _, desc := range listed {
		if desc.Digest == own {
			continue
		}
		e, err := fetchOne(d, desc.Digest, reg)
		switch {
		case errors.Is(err, errNotBundle):
			continue
		case err != nil && mayAdmit:
			return fmt.Errorf("%w: referrer %s of %s: %w", ErrUnreadNewer, desc.Digest, d, err)
		case err != nil:
			continue // a FAILED is written anyway: refusing it could leave an older PASSED alone
		}
		if t, ok := trustedTime(e, d, predicateType, reg.Trust); ok && t.supersedes(mine) {
			return fmt.Errorf("%w: referrer %s of %s is signed at %s", ErrStaleVerdict, desc.Digest, d, t.tv.Format(time.RFC3339))
		}
	}
	return nil
}

// trustedTime is e's verdict time when e is a VSA about d of predicateType
// that trust vouches for, the only VSAs that can make a --replace stale.
func trustedTime(e dsse.Envelope, d name.Digest, predicateType string, trust ReplaceTrust) (verdictTime, bool) {
	pt, err := checkEnvelope(e, d)
	if err != nil || pt != predicateType || !trust.Vouches(e) {
		return verdictTime{}, false
	}
	t, err := signedTime(e, pt)
	return t, err == nil
}

// PruneError reports an attach that is confirmed but could not remove every
// older VSA. The older ones stay, which Kyverno holds against the image until
// they fail its freshness rule; attach again to finish.
type PruneError struct {
	Attached v1.Hash
	Left     []v1.Hash // older candidates that could not be read, ordered or deleted
	Cause    error
}

func (e *PruneError) Error() string {
	return fmt.Sprintf("--replace: %s is attached, but %d older referrer(s) %v were not removed: %v", e.Attached, len(e.Left), e.Left, e.Cause)
}

func (e *PruneError) Unwrap() error { return e.Cause }

// prepare checks env against d and builds the referrer to write.
func prepare(d name.Digest, env dsse.Envelope, reg Registry, opts ocibundle.Options) (referrer, string, error) {
	predicateType, err := checkEnvelope(env, d)
	if err != nil {
		return referrer{}, "", err
	}
	subject, err := remote.Head(d, reg.opts()...)
	if err != nil {
		return referrer{}, "", fmt.Errorf("image %s: %w", d, err)
	}
	if subject.Digest.String() != d.DigestStr() {
		return referrer{}, "", fmt.Errorf("registry answered %s for %s", subject.Digest, d.DigestStr())
	}
	b, err := ocibundle.FromEnvelopeWith(env, opts)
	if err != nil {
		return referrer{}, "", err
	}
	if int64(len(b)) > maxBundleBytes {
		return referrer{}, "", fmt.Errorf("bundle is %d bytes, over the cap of %d that fetch reads", len(b), maxBundleBytes)
	}
	r, err := newReferrer(*subject, b, predicateType)
	return r, predicateType, err
}

// admit refuses a registry without the OCI referrers API, and a write that
// would grow a subject already at the cap.
//
// Without the referrers API, ggcr keeps the listing in the distribution
// spec's sha256-<hex> fallback tag index, which a manifest delete does not
// edit, so --replace could not remove an entry and a dangling one would stop
// every later fetch. So attach writes only through the API; fetch still reads
// a fallback index.
//
// The cap is a resource bound, not a safety property: Kyverno 1.19.1 reads at
// most 50 referrers and denies above that, so an over-cap subject is closed,
// never open. Concurrent attaches admitted just under the cap can overshoot
// it by the number of writers. A replace is always admitted: it is the
// operation that shrinks the list, so the list's length cannot be a reason
// to refuse it, and the listing it reads back is not length-capped either.
func admit(d name.Digest, own v1.Hash, replace bool, reg Registry) error {
	existing, native, err := listReferrers(d, reg)
	if err != nil {
		return err
	}
	if !native {
		return fmt.Errorf("%s does not serve the OCI referrers API; cilock attach writes only through it, because an entry in a fallback tag index cannot be removed again", d.Context())
	}
	if containsDigest(existing, own) {
		return nil // a re-write of a listed manifest grows nothing
	}
	if len(existing) >= maxReferrers && !replace {
		return fmt.Errorf("%s already has %d referrers, the cap; another would leave its attestations unreadable to fetch (--replace is still accepted, it removes the superseded ones)", d, len(existing))
	}
	return nil
}

// vsaPredicateType is the one predicate type whose signed time orders it.
const vsaPredicateType = "https://slsa.dev/verification_summary/v1"

// maxFutureSkew is how far ahead of this host's clock a VSA's timeVerified may
// be. A clock running ahead would let its VSA outrank, and so delete, a newer
// verdict from a correct clock.
var maxFutureSkew = 5 * time.Minute

// signedTime is the timeVerified the statement signs, cross-checked against
// the envelope's RFC 3161 tokens (ordering.go). --replace orders by it and
// nothing else: wall-clock order of attaches, listing order and manifest
// digests carry no meaning. An error is a statement --replace cannot read at
// all; a readable one whose time it cannot trust comes back unorderable.
func signedTime(env dsse.Envelope, predicateType string) (verdictTime, error) {
	if predicateType != vsaPredicateType {
		return verdictTime{}, fmt.Errorf("predicate type %q has no signed time to order by; --replace supports %s", predicateType, vsaPredicateType)
	}
	var st struct {
		Predicate struct {
			TimeVerified time.Time `json:"timeVerified"`
		} `json:"predicate"`
	}
	if err := json.Unmarshal(env.Payload, &st); err != nil {
		return verdictTime{}, fmt.Errorf("cannot read timeVerified: %w", err)
	}
	t := st.Predicate.TimeVerified
	if t.IsZero() {
		return verdictTime{}, errors.New("the statement has no timeVerified to order by")
	}
	v := verdictTime{tv: t}
	v.crossCheck(env)
	if v.unorderable == "" && t.After(time.Now().Add(maxFutureSkew)) {
		v.unorderable = fmt.Sprintf("timeVerified %s is more than %s ahead of this host's clock", t.Format(time.RFC3339), maxFutureSkew)
	}
	return v, nil
}

// ErrUnorderable marks a --replace whose own VSA's signed time cannot be
// trusted to order it. Nothing is written: a VSA that could outrank a newer
// verdict on a wrong clock must not be the one deciding what to delete.
var ErrUnorderable = errors.New("--replace: this VSA's signed time cannot order it")

// mineTime is signedTime for the VSA being attached with --replace, which
// must be orderable.
func mineTime(env dsse.Envelope, predicateType string) (verdictTime, error) {
	v, err := signedTime(env, predicateType)
	if err != nil {
		return verdictTime{}, fmt.Errorf("--replace: %w", err)
	}
	if v.unorderable != "" {
		return verdictTime{}, fmt.Errorf("%w: %s", ErrUnorderable, v.unorderable)
	}
	return v, nil
}

// prune deletes the bundles in listed whose statement has predicateType and a
// signed time mine supersedes. h, which the caller saw listed, is the newer
// VSA that justifies each delete. A candidate that cannot be read or ordered
// is left, since leaving a referrer can never admit more.
func prune(d name.Digest, h v1.Hash, mine verdictTime, predicateType string, listed []v1.Descriptor, reg Registry) error {
	left := &leftovers{}
	var deleted []v1.Hash
	for _, desc := range listed {
		if desc.Digest == h {
			continue
		}
		t, ok, err := signedTimeOf(d, desc.Digest, predicateType, reg)
		switch {
		case err != nil:
			left.add(desc.Digest, err)
		case ok && t.unorderable != "" && !mine.supersedes(t):
			left.add(desc.Digest, fmt.Errorf("cannot order it: %s", t.unorderable))
		case !ok || !mine.supersedes(t):
			// Not a statement of this type about d, or newer, or not provably
			// older: it stays.
		default:
			if err := deleteManifest(d, desc.Digest, reg); err != nil {
				left.add(desc.Digest, err)
				continue
			}
			deleted = append(deleted, desc.Digest)
		}
	}
	if len(deleted) > 0 {
		confirmPruned(d, deleted, left, reg)
	}
	if len(left.hashes) == 0 {
		return nil
	}
	return &PruneError{Attached: h, Left: left.hashes, Cause: left.first}
}

// leftovers collects the candidates prune could not remove.
type leftovers struct {
	hashes []v1.Hash
	first  error
}

func (l *leftovers) add(x v1.Hash, err error) {
	l.hashes = append(l.hashes, x)
	if l.first == nil {
		l.first = fmt.Errorf("%s: %w", x, err)
	}
}

// signedTimeOf reads referrer x of d. ok is false for anything that is not a
// bundle holding a statement about d of predicateType (another tool's
// referrer, a bundle another attach already removed). err is for a referrer
// that should be one of ours and cannot be read; one it can read but not
// trust to order comes back ok and marked unorderable.
func signedTimeOf(d name.Digest, x v1.Hash, predicateType string, reg Registry) (t verdictTime, ok bool, err error) {
	e, err := fetchOne(d, x, reg)
	switch {
	case errors.Is(err, errNotBundle):
		return verdictTime{}, false, nil
	case errors.Is(err, errManifestAbsent):
		// The manifest itself 404s: another attach removed it first. A listed
		// manifest whose bundle blob 404s is not gone, and Fetch still fails
		// on it, so that falls through as an error and stays a leftover.
		return verdictTime{}, false, nil
	case err != nil:
		return verdictTime{}, false, err
	}
	pt, cerr := checkEnvelope(e, d)
	if cerr != nil || pt != predicateType {
		return verdictTime{}, false, nil //nolint:nilerr // a statement not about d, or of another type, is not ours to replace
	}
	t, err = signedTime(e, pt)
	return t, err == nil, err
}

// confirmPruned waits for the listing to drop deleted and records any the
// registry still lists.
func confirmPruned(d name.Digest, deleted []v1.Hash, left *leftovers, reg Registry) {
	gone := func(l []v1.Descriptor) bool {
		for _, x := range deleted {
			if containsDigest(l, x) {
				return false
			}
		}
		return true
	}
	after, err := settledReferrers(d, gone, reg)
	if err != nil {
		for _, x := range deleted {
			left.add(x, fmt.Errorf("deleted, but the read-back failed: %w", err))
		}
		return
	}
	for _, x := range deleted {
		if containsDigest(after, x) {
			left.add(x, fmt.Errorf("deleted but still listed after %d read-backs; the registry's referrers index has not dropped it", settleAttempts))
		}
	}
}

// deleteManifest deletes digest h of d's repository; a 404 is success.
func deleteManifest(d name.Digest, h v1.Hash, reg Registry) error {
	err := remote.Delete(d.Context().Digest(h.String()), reg.opts()...)
	var terr *transport.Error
	if err != nil && !(errors.As(err, &terr) && terr.StatusCode == http.StatusNotFound) {
		return err
	}
	return nil
}

// referrer is a bundle referrer ready to write: its blobs and the manifest
// that names subject. The manifest is deterministic, so attaching the same
// envelope twice is one referrer, and a retried or late PUT of it lands on
// the digest already there.
type referrer struct {
	layer, cfg blobInfo
	manifest   []byte
	digest     v1.Hash
}

func newReferrer(subject v1.Descriptor, b []byte, predicateType string) (referrer, error) {
	layer, cfg := blob(b, ocibundle.MediaType), blob(emptyConfig, emptyConfigType)
	m, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     types.OCIManifestSchema1,
		"artifactType":  ocibundle.MediaType,
		"config":        v1.Descriptor{MediaType: emptyConfigType, Digest: cfg.digest, Size: cfg.size},
		"layers":        []v1.Descriptor{{MediaType: ocibundle.MediaType, Digest: layer.digest, Size: layer.size}},
		"subject":       v1.Descriptor{MediaType: subject.MediaType, Digest: subject.Digest, Size: subject.Size},
		"annotations": map[string]string{
			"dev.sigstore.bundle.content":       "dsse-envelope",
			"dev.sigstore.bundle.predicateType": predicateType,
		},
	})
	if err != nil {
		return referrer{}, err
	}
	h, _, err := v1.SHA256(bytes.NewReader(m))
	if err != nil {
		return referrer{}, err
	}
	return referrer{layer: layer, cfg: cfg, manifest: m, digest: h}, nil
}

// write pushes the empty config, the bundle and then the manifest.
func (r referrer) write(d name.Digest, reg Registry) (v1.Hash, error) {
	for _, x := range []blobInfo{r.cfg, r.layer} {
		if err := remote.WriteLayer(d.Context(), static.NewLayer(x.b, x.mt), reg.opts()...); err != nil {
			return v1.Hash{}, err
		}
	}
	return r.digest, remote.Put(d.Context().Digest(r.digest.String()), rawManifest{r.manifest}, reg.opts()...)
}

// Fetch returns every bundle referrer of d whose signed statement names d
// and, when predicateType is set, has that predicate type.
func Fetch(d name.Digest, predicateType string, reg Registry) ([]dsse.Envelope, error) {
	listed, err := referrers(d, reg)
	if err != nil {
		return nil, err
	}
	var out []dsse.Envelope
	for _, desc := range listed {
		e, err := fetchOne(d, desc.Digest, reg)
		if errors.Is(err, errNotBundle) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("referrer %s: %w", desc.Digest, err)
		}
		pt, err := checkEnvelope(e, d)
		if err != nil {
			return nil, fmt.Errorf("referrer %s: %w", desc.Digest, err)
		}
		if predicateType == "" || pt == predicateType {
			out = append(out, e)
		}
	}
	return out, nil
}

// referrers lists every referrer of d. It does not filter on the listing's
// artifactType: registries fill that field differently (ggcr's own registry
// reports the config media type), so fetchOne decides from the manifest.
//
// ggcr reads one response and does not follow a Link header, so a listing
// the registry pages would be partial. referrers refuses it rather than let
// fetch, the cap, or --replace act on part of the list. The listing goes
// through the caller's transport, wrapped to read the response headers.
func referrers(d name.Digest, reg Registry) ([]v1.Descriptor, error) {
	l, _, err := listReferrers(d, reg)
	if err == nil && len(l) > maxReferrers {
		return nil, fmt.Errorf("%w: %s has %d referrers, the cap is %d", errOverCap, d, len(l), maxReferrers)
	}
	return l, err
}

// listReferrers is referrers, and also reports whether the registry served
// the referrers API itself (a 200 from /referrers/) rather than ggcr falling
// back to the tag index.
func listReferrers(d name.Digest, reg Registry) ([]v1.Descriptor, bool, error) {
	watch := &pageWatch{base: reg.transport(), path: "/v2/" + d.RepositoryStr() + "/referrers/" + d.DigestStr()}
	idx, err := remote.Referrers(d, append(reg.opts(), remote.WithTransport(watch))...)
	if err != nil {
		return nil, false, fmt.Errorf("list referrers of %s: %w", d, err)
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return nil, false, err
	}
	if watch.paged.Load() {
		return nil, false, fmt.Errorf("the registry pages the referrers list of %s, and cilock reads only one page; it refuses a partial list", d)
	}
	return im.Manifests, watch.native.Load(), nil
}

// Route says where a listing came from.
type Route string

const (
	// RouteReferrersAPI is GET /v2/<name>/referrers/<digest>.
	RouteReferrersAPI Route = "referrers-api"
	// RouteFallbackIndex is the distribution spec's sha256-<hex> tag index,
	// read when the registry has no referrers API. A legacy cosign .att tag is
	// not read here.
	RouteFallbackIndex Route = "fallback-index"
)

// Referrers lists every referrer of d, whatever its type: the unfiltered
// count Kyverno 1.19.1 compares with its limit of 50. It refuses a paged
// listing and is not capped by count (ggcr bounds the bytes). Route reports whether
// the registry answered the referrers API or ggcr read the fallback index.
func Referrers(d name.Digest, reg Registry) ([]v1.Descriptor, Route, error) {
	l, native, err := listReferrers(d, reg)
	if err != nil {
		return nil, "", err
	}
	if native {
		return l, RouteReferrersAPI, nil
	}
	return l, RouteFallbackIndex, nil
}

// FetchOne reads referrer h of d: it must be a Sigstore bundle manifest naming
// d as its subject, with one bundle layer, and returns the envelope rebuilt
// from it. A referrer that is not a bundle returns an error for which
// IsNotBundle is true.
func FetchOne(d name.Digest, h v1.Hash, reg Registry) (dsse.Envelope, error) {
	return fetchOne(d, h, reg)
}

// IsNotBundle reports whether err from FetchOne means the referrer is another
// tool's (a signature, an SBOM), not a failure.
func IsNotBundle(err error) bool { return errors.Is(err, errNotBundle) }

// errOverCap marks a referrers listing longer than maxReferrers, which fetch
// refuses to read.
var errOverCap = errors.New("over the referrer cap")

// pageWatch watches the one referrers API request for d (path, exactly: a
// repository may itself be named "referrers/..."). It notes whether that
// request answered 200, and whether the response carries a Link header (OCI
// distribution spec, "Listing Referrers": the next page is a Link).
type pageWatch struct {
	base          http.RoundTripper
	path          string
	paged, native atomic.Bool
}

func (p *pageWatch) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := p.base.RoundTrip(req)
	if err == nil && req.URL.Path == p.path {
		// ggcr, and so Kyverno, takes the API's answer only for a 200 whose
		// Content-Type is exactly the OCI index type (remote/referrers.go);
		// anything else sends it to the sha256-<hex> tag.
		if resp.StatusCode == http.StatusOK && resp.Header.Get("Content-Type") == string(types.OCIImageIndex) {
			p.native.Store(true)
		}
		// The distribution spec uses Link on this endpoint only to point at
		// the next page. Any Link counts, so no spelling of rel (spaces,
		// relation lists, other casing) can pass a partial list as whole.
		if len(resp.Header.Values("Link")) > 0 {
			p.paged.Store(true)
		}
	}
	return resp, err
}

// The referrers index can trail a write: JFrog Container Registry 7.161.26
// still listed a deleted referrer when read straight after the DELETE
// (measured 2026-10-15). Read-backs poll until the listing shows the change
// or the attempts run out, and then report what the registry still says.
var (
	settleAttempts = 20
	settleInterval = 500 * time.Millisecond
)

// settledReferrers is a variable so a test can stand in a lagging index.
var settledReferrers = func(d name.Digest, done func([]v1.Descriptor) bool, reg Registry) ([]v1.Descriptor, error) {
	for i := 0; ; i++ {
		l, _, err := listReferrers(d, reg)
		if err != nil || done(l) || i+1 >= settleAttempts {
			return l, err
		}
		time.Sleep(settleInterval)
	}
}

// errNotBundle marks a referrer that is not a Sigstore bundle (a signature,
// an SBOM): not ours to read, so it is skipped rather than refused.
var errNotBundle = errors.New("not a sigstore bundle referrer")

// errManifestAbsent marks a 404 for the referrer manifest itself and for
// nothing fetchOne reads after it: a bundle blob missing under a manifest the
// registry still serves is a broken referrer, not a removed one.
var errManifestAbsent = errors.New("referrer manifest not found")

// fetchOne reads one referrer by digest. The referrers listing is a hint:
// the manifest must itself name d as its subject and carry one bundle.
func fetchOne(d name.Digest, h v1.Hash, reg Registry) (dsse.Envelope, error) {
	desc, err := remote.Get(d.Context().Digest(h.String()), reg.opts()...)
	var terr *transport.Error
	if errors.As(err, &terr) && terr.StatusCode == http.StatusNotFound {
		return dsse.Envelope{}, fmt.Errorf("%w: %w", errManifestAbsent, err)
	}
	if err != nil {
		return dsse.Envelope{}, err
	}
	var m v1.Manifest
	if err := json.Unmarshal(desc.Manifest, &m); err != nil {
		return dsse.Envelope{}, err
	}
	if m.ArtifactType != ocibundle.MediaType {
		return dsse.Envelope{}, errNotBundle
	}
	if m.Subject == nil || m.Subject.Digest.String() != d.DigestStr() {
		return dsse.Envelope{}, fmt.Errorf("manifest subject is not %s", d.DigestStr())
	}
	if len(m.Layers) != 1 || m.Layers[0].MediaType != ocibundle.MediaType {
		return dsse.Envelope{}, errors.New("manifest does not carry exactly one sigstore bundle layer")
	}
	if m.Layers[0].Size > maxBundleBytes {
		return dsse.Envelope{}, fmt.Errorf("bundle is %d bytes, over the cap of %d", m.Layers[0].Size, maxBundleBytes)
	}
	l, err := remote.Layer(d.Context().Digest(m.Layers[0].Digest.String()), reg.opts()...)
	if err != nil {
		return dsse.Envelope{}, err
	}
	rc, err := l.Compressed() // verifies the digest as it reads
	if err != nil {
		return dsse.Envelope{}, err
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, maxBundleBytes+1))
	if err != nil {
		return dsse.Envelope{}, err
	}
	if int64(len(b)) != m.Layers[0].Size {
		return dsse.Envelope{}, fmt.Errorf("bundle is %d bytes, its descriptor says %d", len(b), m.Layers[0].Size)
	}
	return ocibundle.ToEnvelope(b)
}

func containsDigest(ds []v1.Descriptor, h v1.Hash) bool {
	for _, d := range ds {
		if d.Digest == h {
			return true
		}
	}
	return false
}

type blobInfo struct {
	b      []byte
	mt     types.MediaType
	digest v1.Hash
	size   int64
}

func blob(b []byte, mt types.MediaType) blobInfo {
	h, n, _ := v1.SHA256(bytes.NewReader(b))
	return blobInfo{b: b, mt: mt, digest: h, size: n}
}
