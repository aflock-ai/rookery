// Copyright 2026 The Rookery Contributors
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

package commandrun

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/invopop/jsonschema"
)

// A large trace moves to a companion (docs/design/planned/command-run-trace-sidecar.md).
//
// A busybox `make -j8` under the ptrace backend signs an 18 MB command-run
// predicate, 13.99 MB of it per-process open lists, and cilock refuses to sign
// a statement over 4 MiB. Above TraceSplitThreshold the producer signs a small
// SKELETON under command-run/v0.3 in the collection and the whole v0.2 document
// as a COMPANION envelope, bound to the skeleton by the sha256 of its bytes.
// A verifier loads the companion, checks the digest, and gives Rego the v0.2
// document it would have read inline.
//
// It is a new type URI, not an additive field of v0.2, because the skeleton
// REMOVES content a deployed policy reads (processes[*].openedFiles). An old
// verifier handed a v0.2-typed skeleton would evaluate a credential-harvest
// rule over no processes and pass; handed an unknown type it finds the step's
// attestation missing and refuses.
const (
	// SkeletonType is the skeleton's predicate URI. Not named *PredicateType on
	// purpose: scripts/gen-attestor-catalog.sh reads the attestor's type from
	// the first constant of that name it finds in the package, which must stay
	// the v0.2 producer type.
	SkeletonType = "https://aflock.ai/attestations/command-run/v0.3"
	// TraceCompanionType is the companion envelope's predicate URI: the
	// coalesced trace/v0.2 body (trace_v02.go). Verifiers also read the first
	// version, attestation.TraceCompanionType, whose body is the v0.2 document.
	TraceCompanionType = attestation.TraceCompanionTypeV02
	// TraceCompanionName is the companion attestor's name and its subject.
	TraceCompanionName = attestation.TraceCompanionSubject

	skeletonDecoderName = "command-run-v0.3"

	// DefaultTraceSplitThreshold is the v0.2 body size above which the trace
	// moves to a companion. A build under it signs byte-identical v0.2.
	// It equals cilock's default --max-attestation-bytes (4 MiB), so the
	// default splits only a trace whose statement that limit already refuses:
	// evidence that signs today keeps its v0.2 shape, and a verifier that
	// predates v0.3 loses nothing it could verify before (#13415). The cilock
	// test TestRunExposesTheTraceSplitThreshold holds the two equal.
	DefaultTraceSplitThreshold = 4 << 20

	// MaxTraceCompanionBytes bounds a companion before any of it is read. It
	// is attestation.MaxTraceCompanionBytes, the one ceiling the producer,
	// this decoder, `cilock verify` and policyverify all read (#13551).
	MaxTraceCompanionBytes = attestation.MaxTraceCompanionBytes
)

// V02TraceRef is the skeleton's signed pointer to its companion.
type V02TraceRef struct {
	// SHA256 is the sha256 of the companion predicate bytes as signed.
	SHA256 string `json:"sha256"`
	// Bytes is the companion predicate's exact length.
	Bytes int `json:"bytes"`
	// Processes and OpenedFiles are counts the verifier re-checks after
	// decoding, so a companion that decodes to a different trace is refused
	// even if its digest were somehow matched.
	Processes   int `json:"processes"`
	OpenedFiles int `json:"openedFiles"`
	// Type is the companion's predicate type when it is not the first one,
	// command-run-trace/v0.1, so the skeleton signs which body shape its
	// digest names (trace_v02.go).
	Type string `json:"type,omitempty"`
	// FanotifyOnly is how many entries of summary.fanotifyOnlyDigests the
	// skeleton left in the companion. Zero means the map stayed in the
	// skeleton (signed before this field existed, or a run with no such
	// paths). The verifier rebuilds the skeleton from the companion with the
	// shape this count implies, so a count that disagrees with the companion,
	// or a map put back, is refused like any other forged claim.
	FanotifyOnly int `json:"fanotifyOnly,omitempty"`
}

// maxTraceCompanionBytes is the one ceiling the producer and the decoder both
// apply, so the producer can never sign a skeleton the decoder refuses. A var
// only so a test can exercise the boundary without a full-size trace.
var maxTraceCompanionBytes = MaxTraceCompanionBytes

var sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func traceSplitConfigOption() registry.Configurer {
	return registry.IntConfigOption(
		"trace-split-threshold",
		"The size in bytes above which the process trace moves out of the command-run statement into a "+
			"command-run-trace companion bound by digest (command-run/v0.3), so a large build stays under "+
			"--max-attestation-bytes with its full process tree intact. 0 never splits.",
		DefaultTraceSplitThreshold,
		func(a attestation.Attestor, threshold int) (attestation.Attestor, error) {
			rc, ok := a.(*CommandRun)
			if !ok {
				return a, fmt.Errorf("unexpected attestor type: %T is not a command-run attestor", a)
			}
			rc.traceSplitThreshold = threshold
			return rc, nil
		},
	)
}

// TraceSkeletonNextEnv set to "1" signs the command-run/v0.3 skeleton in the
// newest shape (skeletonNext: fanotify-only digests moved to the companion,
// closeWrites, write-span columns and deleted-product diagnostics in the
// skeleton). Off by default: the skeleton keeps the shape the latest released
// cilock verifier reads, so a release is not refused by the earlier GA that
// judges it. Turn it on only once a released cilock reads the new shape. An
// environment variable rather than a flag keeps it out of the CLI surface and
// the docs catalog, which a flag would add to for a switch with one planned
// lifetime.
const TraceSkeletonNextEnv = "CILOCK_COMMAND_RUN_SKELETON_NEXT"

// WithTraceSkeletonNext signs the skeleton in the newest shape (skeletonNext).
func WithTraceSkeletonNext(on bool) Option {
	return func(rc *CommandRun) { rc.traceSkeletonNext = on }
}

func (rc *CommandRun) skeletonShape() skeletonShape {
	if rc.traceSkeletonNext {
		return skeletonNext
	}
	return skeletonCompat
}

// WithTraceSplitThreshold sets the v0.2 body size above which the trace moves
// to a companion. Zero or less never splits.
func WithTraceSplitThreshold(n int) Option {
	return func(rc *CommandRun) { rc.traceSplitThreshold = n }
}

// traceSplit is the producer's split state: the companion bytes and the
// skeleton that references them, both fixed at the end of Attest.
type traceSplit struct {
	body     []byte // the v0.2 predicate, exactly as it will sit in the companion statement
	skeleton []byte // the v0.3 predicate
}

// splitTraceIfLarge decides, once the trace is complete, whether this run
// signs a skeleton and a companion. The decision is on size alone: no field is
// chosen for removal by what it says, so nothing is dropped.
func (rc *CommandRun) splitTraceIfLarge() error {
	rc.traceOut = nil
	if rc.traceSplitThreshold <= 0 || len(rc.Processes) == 0 {
		return nil
	}
	v02 := rc.ToV02()
	full, _, err := MarshalV02WithSections(v02)
	if err != nil {
		return fmt.Errorf("command-run trace: marshal: %w", err)
	}
	if len(full) <= rc.traceSplitThreshold {
		return nil
	}
	coalesced, view, err := marshalTraceV02(v02)
	if err != nil {
		return fmt.Errorf("command-run trace: marshal companion: %w", err)
	}
	// The companion statement embeds these bytes through encoding/json, which
	// compacts and HTML-escapes a RawMessage. Take that form now so the digest
	// is over the bytes that are signed.
	body, err := json.Marshal(json.RawMessage(coalesced))
	if err != nil {
		return fmt.Errorf("command-run trace: encode companion: %w", err)
	}
	// The decoder refuses a pointer over this ceiling, so a skeleton naming a
	// bigger companion is evidence no verifier can accept even with the exact
	// companion in hand. Refuse to sign it rather than sign something unverifiable.
	if len(body) > maxTraceCompanionBytes {
		return fmt.Errorf("command-run trace: the companion is %d bytes, over the %d-byte ceiling a verifier accepts", len(body), maxTraceCompanionBytes)
	}
	skeleton, _, err := MarshalV02WithSections(skeletonBuild(view, body, rc.skeletonShape()))
	if err != nil {
		return fmt.Errorf("command-run trace: marshal skeleton: %w", err)
	}
	rc.traceOut = &traceSplit{body: body, skeleton: skeleton}
	return nil
}

// skeletonShape is which of the skeleton shapes a producer signs and a
// verifier accepts. A verifier rebuilds the skeleton from the companion and
// requires the signed one to be it key for key, so a skeleton that carries a
// field the pinned GA verifier does not know is refused by that verifier even
// with the exact companion in hand (nightly rehearsal 43570987847: cilock 4.10.0
// against a skeleton from main). The release gate is judged by an earlier GA
// (deploy/dist/release-verifier.json, the two-release rule), so the shape a
// release build signs is the one that GA reads until a newer GA ships.
type skeletonShape int

const (
	// skeletonCompat is the shape cilock 4.10.0 reads: the fanotify-only map
	// stays in summary, and the fields added after 4.10.0 are left out of the
	// skeleton (they remain in the digest-bound companion, which is where a
	// policy reads them): closeWrites, meta.writeSpanColumns,
	// summary.diagnostics.productsDeleted*, ptraceFilesReceived,
	// ptraceMemoryCrossProcess, ptraceSetIdBrokered, endpointSecurity and
	// capture.writers' filesReceived, receiptsObserved, memoryCrossProcess and
	// memoryAccessObserved (release-fanout 44173941360 refused v4.11.0-rc.1 on
	// these; the full list is every json key path V02Predicate gained after
	// v4.10.0), and since #25439 also _meta.resources and the rest
	// stripKeysAfterReleasedVerifier names. The default.
	skeletonCompat skeletonShape = iota
	// skeletonNext moves the fanotify-only map to the companion and keeps every
	// field in the skeleton (#19465, #19570, #19561, #19711). Opt in with
	// --attestor-command-run-trace-skeleton-next once a GA verifier reads it.
	skeletonNext
	// skeletonNextAttached is skeletonNext with the fanotify-only map still in
	// the skeleton. A verifier accepts it because a run with no fanotify-only
	// paths signs it under skeletonNext: the signed pointer cannot tell the two
	// apart, and the shape is only ever compared, never trusted.
	skeletonNextAttached
	// skeletonCompatBefore20959 is skeletonCompat as it was signed until #20959:
	// the fields added after 4.10.0 are left out, except the ptrace gap
	// counters, endpointSecurity and capture.writers' flags, which stayed in. A
	// producer never signs it now. A verifier tries it because captures taken
	// by a cilock of that era (train-ebpf-6d, cilock 20d24184796) still sit in
	// storage, and a skeleton is only ever compared with the rebuild, never
	// trusted.
	skeletonCompatBefore20959
	// skeletonCompatBefore25439 is skeletonCompat as it was signed until #25439:
	// it kept _meta.resources, the tracer privilege's forkThreadDropped and
	// retained, summary.coverage.lookups and the diagnostics' lookup, eBPF
	// descendant, openat2, ptraceSeccomp and productsAllExcludedAsCache fields,
	// none of which cilock 4.10.0 knows (release rehearsal 48017106698). A
	// producer never signs it now; a verifier tries it for what cilock signed
	// before the fix.
	skeletonCompatBefore25439
)

// skeletonOf is the v0.3 skeleton of a v0.2 document whose companion predicate
// is body, in the default shape: every claim the document makes, less the trace
// tables, plus the signed pointer to body. The producer signs it and the
// verifier rebuilds it from the companion, so the two can never disagree about
// what it holds.
func skeletonOf(v02 *V02Predicate, body []byte) *V02Predicate {
	return skeletonBuild(v02, body, skeletonCompat)
}

// skeletonBuild is skeletonOf in a chosen shape, the one choice a verifier must
// be able to reproduce for skeletons signed in an earlier shape. A 28k-path eBPF
// build carries 4.3 MB of fanotify-only digests in summary, which alone fills
// the statement, so skeletonCompat is the shape a very large build can outgrow.
func skeletonBuild(v02 *V02Predicate, body []byte, shape skeletonShape) *V02Predicate {
	openedFiles := 0
	for i := range v02.Processes {
		openedFiles += len(v02.Processes[i].OpenedFiles)
	}
	return skeletonBuildCounted(v02, len(v02.Processes), openedFiles, body, shape)
}

// skeletonShapesFor is the shapes a verifier tries for a signed pointer. A
// pointer that counts fanotify-only digests can only be skeletonNext.
func skeletonShapesFor(detached bool) []skeletonShape {
	if detached {
		return []skeletonShape{skeletonNext}
	}
	return []skeletonShape{skeletonCompat, skeletonNextAttached, skeletonCompatBefore20959, skeletonCompatBefore25439}
}

// skeletonBuildCounted is skeletonBuild for a caller that counted the
// processes and their wire openedFiles entries itself (the streaming path
// never holds them); v02.Processes is not read.
func skeletonBuildCounted(v02 *V02Predicate, processes, openedFiles int, body []byte, shape skeletonShape) *V02Predicate {
	sum := sha256.Sum256(body)
	skel := *v02
	skel.Meta.Version = "v0.3"
	skel.Meta.WriteColumns = nil
	skel.Meta.Sections = nil
	skel.Meta.Trace = &V02TraceRef{
		SHA256:      hex.EncodeToString(sum[:]),
		Bytes:       len(body),
		Processes:   processes,
		OpenedFiles: openedFiles,
	}
	if v02.Meta.Version == traceBodyVersionV02 {
		skel.Meta.Trace.Type = attestation.TraceCompanionTypeV02
	}
	if shape == skeletonCompat || shape == skeletonCompatBefore20959 || shape == skeletonCompatBefore25439 {
		skel.Meta.WriteSpanColumns = nil
		skel.CloseWrites = nil
		if skel.Summary != nil {
			summary := *skel.Summary
			summary.Diagnostics.ProductsDeletedBeforeEnd = 0
			summary.Diagnostics.ProductsDeletedObserved = 0
			summary.Diagnostics.ProductsDeletedPreexisting = 0
			summary.Diagnostics.ProductsDeletedPaths = nil
			if c := summary.Diagnostics.Capture; c != nil && c.Proc != nil {
				// capture.proc (the resolved /proc targets and renames) is newer
				// than every pinned verifier; it stays in the companion.
				capture := *c
				capture.Proc = nil
				summary.Diagnostics.Capture = &capture
			}
			skel.Summary = &summary
		}
	}
	if shape == skeletonCompat || shape == skeletonCompatBefore25439 {
		if skel.Summary != nil {
			summary := *skel.Summary
			summary.Diagnostics.PtraceFilesReceived = 0
			summary.Diagnostics.PtraceMemoryCrossProcess = 0
			summary.Diagnostics.PtraceSetIDBrokered = 0
			summary.Diagnostics.ES = nil
			if c := summary.Diagnostics.Capture; c != nil && c.Writers != nil {
				// Copy, never edit: both pointers are the run's own.
				capture, writers := *c, *c.Writers
				writers.FilesReceived = 0
				writers.ReceiptsObserved = false
				writers.MemoryCrossProcess = 0
				writers.MemoryAccessObserved = false
				writers.RaceEvents = nil
				writers.RaceEventsObserved = false
				writers.RaceBuild, writers.RaceOutside, writers.RaceUnknown = 0, 0, 0
				capture.Writers = &writers
				summary.Diagnostics.Capture = &capture
			}
			skel.Summary = &summary
		}
	}
	if shape == skeletonCompat {
		stripKeysAfterReleasedVerifier(&skel)
	}
	if shape == skeletonNext && v02.Summary != nil && len(v02.Summary.FanotifyOnlyDigests) > 0 {
		// Copy, never edit: v02.Summary is the run's own summary.
		summary := *v02.Summary
		summary.FanotifyOnlyDigests = nil
		skel.Summary = &summary
		skel.Meta.Trace.FanotifyOnly = len(v02.Summary.FanotifyOnlyDigests)
	}
	skel.Digests = []V02DigestEntry{}
	skel.Paths = []string{}
	skel.Comms = []string{}
	skel.Cmdlines = nil
	skel.Processes = []V02Process{}
	return &skel
}

// stripKeysAfterReleasedVerifier leaves out of a compat skeleton the keys
// skeletonCompatBefore25439 still signed that cilock 4.10.0 does not know
// (#25439). It copies every pointer it edits: skel shares them with the run.
// TestCompatSkeletonCarriesOnlyKeysTheReleasedVerifierKnows holds the compat
// shape to 4.10.0's key names, so a field added later fails there first.
func stripKeysAfterReleasedVerifier(skel *V02Predicate) {
	skel.Meta.Resources = nil
	if h := skel.Meta.Host; h != nil && h.Tracer != nil && h.Tracer.Privilege != nil {
		host, tracer, privilege := *h, *h.Tracer, *h.Tracer.Privilege
		privilege.ForkThreadDropped = nil
		privilege.Retained = nil
		tracer.Privilege = &privilege
		host.Tracer = &tracer
		skel.Meta.Host = &host
	}
	if skel.Summary == nil {
		return
	}
	summary := *skel.Summary
	if summary.Coverage != nil {
		coverage := *summary.Coverage
		coverage.Lookups = nil
		summary.Coverage = &coverage
	}
	d := &summary.Diagnostics
	d.PtraceSeccomp = ""
	d.LookupsObserved = nil
	d.LookupsLost = 0
	d.LookupsInheritedSeccomp = false
	d.PtraceOpenat2Refused = 0
	d.PtraceOpenat2Unproven = 0
	d.EBPFDescendantsKilled = 0
	d.EBPFDescendantsUnconfirmed = 0
	d.ProductsAllExcludedAsCache = false
	skel.Summary = &summary
}

// Companions implements attestation.CompanionExporter: the full v0.2 trace,
// when this run split it.
func (rc *CommandRun) Companions() []attestation.Attestor {
	if rc.traceOut == nil {
		return nil
	}
	return []attestation.Attestor{&traceCompanion{body: rc.traceOut.body}}
}

// CompanionTypes implements attestation.CompanionTyper.
func (rc *CommandRun) CompanionTypes() []string { return []string{TraceCompanionType} }

var (
	_ attestation.CompanionExporter = (*CommandRun)(nil)
	_ attestation.CompanionTyper    = (*CommandRun)(nil)
)

// traceCompanion carries the v0.2 body unchanged. Like the material inventory
// companion it is derived, never collected on its own.
type traceCompanion struct{ body []byte }

func (c *traceCompanion) Name() string                 { return TraceCompanionName }
func (c *traceCompanion) Type() string                 { return TraceCompanionType }
func (c *traceCompanion) RunType() attestation.RunType { return RunType }
func (c *traceCompanion) Attest(*attestation.AttestationContext) error {
	return errors.New("command-run trace is a companion of the command-run attestor and cannot attest directly")
}
func (c *traceCompanion) Schema() *jsonschema.Schema { return traceV02Schema() }
func (c *traceCompanion) MarshalJSON() ([]byte, error) {
	// encoding/json compacts and HTML-escapes Marshaler output; refuse a body
	// that would change under the digest subject.
	again, err := json.Marshal(json.RawMessage(c.body))
	if err != nil {
		return nil, err
	}
	if string(again) != string(c.body) {
		return nil, errors.New("command-run trace: companion encoding must preserve the exact predicate bytes")
	}
	return append([]byte(nil), c.body...), nil
}

// Subjects binds the companion by the digest the skeleton signs. Own subject
// only: it is never reachable from a commit-keyed lookup.
func (c *traceCompanion) Subjects() map[string]cryptoutil.DigestSet {
	sum := sha256.Sum256(c.body)
	return map[string]cryptoutil.DigestSet{
		TraceCompanionName: {{Hash: crypto.SHA256}: hex.EncodeToString(sum[:])},
	}
}

// SkeletonDecoder decodes a command-run/v0.3 skeleton. It is the signed
// skeleton and only that: it marshals as the bytes it decoded, whatever has
// been done with its companion, so a collection carrying it serializes as the
// signed collection and decodes back through this decoder. HydrateTrace
// returns the v0.2 run the companion holds as a separate attestor, which is
// what a verifier evaluates; nothing a gate does is left behind on the
// skeleton for the next reader to misread.
type SkeletonDecoder struct {
	raw json.RawMessage
	ref *V02TraceRef
}

func newSkeletonDecoder() *SkeletonDecoder { return &SkeletonDecoder{} }

func (d *SkeletonDecoder) Name() string                 { return skeletonDecoderName }
func (d *SkeletonDecoder) Type() string                 { return SkeletonType }
func (d *SkeletonDecoder) RunType() attestation.RunType { return RunType }
func (d *SkeletonDecoder) Schema() *jsonschema.Schema   { return v02Schema() }
func (d *SkeletonDecoder) Attest(*attestation.AttestationContext) error {
	return errors.New("command-run v0.3 decoder is verify-only: the command-run attestor produces it")
}

// UnmarshalJSON reads the skeleton and refuses one whose pointer is unusable.
func (d *SkeletonDecoder) UnmarshalJSON(data []byte) error {
	var s struct {
		Meta struct {
			Version string       `json:"version"`
			Trace   *V02TraceRef `json:"trace"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("command-run v0.3 unmarshal: %w", err)
	}
	if s.Meta.Version != "v0.3" {
		return fmt.Errorf("command-run v0.3 unmarshal: _meta.version is %q, not v0.3", s.Meta.Version)
	}
	t := s.Meta.Trace
	if t == nil || !sha256HexRe.MatchString(t.SHA256) || t.Bytes <= 0 || t.Bytes > maxTraceCompanionBytes || t.Processes < 0 || t.FanotifyOnly < 0 ||
		(t.Type != "" && t.Type != attestation.TraceCompanionTypeV02) {
		return errors.New("command-run v0.3 unmarshal: _meta.trace does not name a usable companion")
	}
	d.raw = append(d.raw[:0], data...)
	d.ref = t
	return nil
}

// MarshalJSON is the skeleton exactly as decoded.
func (d *SkeletonDecoder) MarshalJSON() ([]byte, error) {
	if d.raw == nil {
		return nil, errors.New("command-run v0.3: nothing decoded")
	}
	return d.raw, nil
}

// TraceDigest is the sha256 the skeleton signs for its companion.
func (d *SkeletonDecoder) TraceDigest() string {
	if d.ref == nil {
		return ""
	}
	return d.ref.SHA256
}

// HydrateTrace returns the v0.2 run the companion holds after checking, in
// order: its length and digest against the signed pointer, that it is a v0.2
// document, and that the skeleton is exactly the one this companion produces
// (skeletonMatches). The skeleton is not changed, on success or failure.
func (d *SkeletonDecoder) HydrateTrace(body []byte) (attestation.Attestor, error) {
	if err := d.checkCompanionBytes(body); err != nil {
		return nil, err
	}
	p, err := decodeTraceBody(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", attestation.ErrTraceMismatch, err)
	}
	if want := traceTypeOf(p); d.ref.Type != want {
		return nil, fmt.Errorf("%w: the skeleton names companion type %q, the body is %q", attestation.ErrTraceMismatch, d.ref.Type, p.Meta.Version)
	}
	run := FromV02(p)
	if run == nil {
		return nil, fmt.Errorf("%w: the companion names a path or digest outside its tables", attestation.ErrTraceMismatch)
	}
	if err := skeletonMatches(d.raw, p, body, d.ref.FanotifyOnly > 0); err != nil {
		return nil, fmt.Errorf("%w: companion disagrees with the skeleton: %w", attestation.ErrTraceMismatch, err)
	}
	return run, nil
}

// checkCompanionBytes is the length and digest binding: the first two checks
// of HydrateTrace, shared with the streaming view so the refusals are one text.
func (d *SkeletonDecoder) checkCompanionBytes(body []byte) error {
	if d.ref == nil {
		return errors.New("command-run v0.3: no skeleton decoded")
	}
	if len(body) != d.ref.Bytes {
		return fmt.Errorf("%w: companion is %d bytes, the skeleton signs %d", attestation.ErrTraceMismatch, len(body), d.ref.Bytes)
	}
	sum := sha256.Sum256(body)
	if got := hex.EncodeToString(sum[:]); got != d.ref.SHA256 {
		return fmt.Errorf("%w: companion hashes to %s, the skeleton signs %s", attestation.ErrTraceMismatch, got, d.ref.SHA256)
	}
	return nil
}

// skeletonMatches rebuilds the skeleton the producer would have signed for
// this companion (skeletonOf) and requires the signed one to be that skeleton,
// key for key, so no claim the skeleton carries (program, scripts, summary, key
// guard, counts, command, exit code, logs, the pointer, or a key this verifier
// does not know) can say anything the companion does not. _meta.sections is
// left out: it is byte offsets into one encoding, and the collection that
// carried the skeleton may have re-encoded it.
//
// detached is whether the signed pointer says the fanotify-only map moved out
// (_meta.trace.fanotifyOnly > 0). Either way the rebuild must equal what was
// signed, so picking the wrong shape only ever refuses.
func skeletonMatches(signed []byte, v02 *V02Predicate, body []byte, detached bool) error {
	openedFiles := 0
	for i := range v02.Processes {
		openedFiles += len(v02.Processes[i].OpenedFiles)
	}
	return skeletonMatchesCounted(signed, v02, len(v02.Processes), openedFiles, body, detached)
}

// skeletonMatchesCounted is skeletonMatches over counts (see skeletonBuildCounted).
// It accepts the signed skeleton when it is the one any shape the signed pointer
// allows (skeletonShapesFor) rebuilds from the companion.
func skeletonMatchesCounted(signed []byte, v02 *V02Predicate, processes, openedFiles int, body []byte, detached bool) error {
	var got map[string]any
	if err := json.Unmarshal(signed, &got); err != nil {
		return err
	}
	dropSections(got)
	for _, shape := range skeletonShapesFor(detached) {
		rebuilt, _, err := MarshalV02WithSections(skeletonBuildCounted(v02, processes, openedFiles, body, shape))
		if err != nil {
			return err
		}
		var want map[string]any
		if err := json.Unmarshal(rebuilt, &want); err != nil {
			return err
		}
		dropSections(want)
		if reflect.DeepEqual(want, got) {
			return nil
		}
	}
	return errors.New("the skeleton is not the one its companion produces")
}

func dropSections(m map[string]any) {
	if meta, ok := m["_meta"].(map[string]any); ok {
		delete(meta, "sections")
	}
}

var _ attestation.TraceHydrator = (*SkeletonDecoder)(nil)

func init() {
	attestation.RegisterAttestation(skeletonDecoderName, SkeletonType, RunType,
		func() attestation.Attestor { return newSkeletonDecoder() })
}

var _ attestation.SizeDetacher = (*CommandRun)(nil)

// DetachForSize moves the trace into its companion whatever its size, because
// the collection carrying it is over the signing limit (attestation.SizeDetacher).
// The split threshold only says when a trace is too big ON ITS OWN; a 3.9 MiB
// trace beside other attestors can still put the statement over. An operator
// who set the threshold to 0 ("never split") is respected.
func (rc *CommandRun) DetachForSize() (string, bool) {
	if rc.traceOut != nil || rc.traceSplitThreshold <= 0 || len(rc.Processes) == 0 {
		return "", false
	}
	saved := rc.traceSplitThreshold
	rc.traceSplitThreshold = 1
	err := rc.splitTraceIfLarge()
	rc.traceSplitThreshold = saved
	if err != nil {
		log.Errorf("command-run: %v", err)
		return "", false
	}
	return "command-run process trace", rc.traceOut != nil
}

// HydratedType is the type of the run HydrateTrace returns, which is the type
// the policy sees for this skeleton's body. With HydrateTraceView it satisfies
// attestation.TraceViewer, which the verifier's page-fault input reads.
func (d *SkeletonDecoder) HydratedType() string { return Type }

// HydrateTraceView is the policy-visible bytes of the run HydrateTrace would
// return (json.Marshal of it), checked exactly as HydrateTrace checks, without
// holding the trace as structs when it can avoid it.
//
// It streams the companion once (StreamNormalize's pass) and verifies the
// signed skeleton from the counts that pass collects. It never decides a
// refusal itself: whenever the stream cannot vouch for the result, or any
// check fails, it runs HydrateTrace and returns its answer, so every refusal
// (ErrTraceMismatch and its text, decode errors) is the typed path's own, and a
// hostile companion costs what it costs today.
func (d *SkeletonDecoder) HydrateTraceView(body []byte) ([]byte, error) {
	if err := d.checkCompanionBytes(body); err != nil {
		return nil, err
	}
	if view, ok := d.streamView(body); ok {
		return view, nil
	}
	run, err := d.HydrateTrace(body)
	if err != nil {
		return nil, err
	}
	return json.Marshal(run)
}

// streamView is the streaming happy path of HydrateTraceView: ok only when the
// stream vouches for the companion and the signed skeleton is the one it
// produces. ok=false decides nothing; the caller asks the typed path.
func (d *SkeletonDecoder) streamView(body []byte) ([]byte, bool) {
	st, ok := streamNormalize(body)
	if !ok {
		return nil, false
	}
	want := ""
	if st.head.Meta.Version == traceBodyVersionV02 {
		want = attestation.TraceCompanionTypeV02
	}
	if d.ref.Type != want ||
		skeletonMatchesCounted(d.raw, &st.head, st.nproc, st.opened, body, d.ref.FanotifyOnly > 0) != nil {
		return nil, false
	}
	return st.view, true
}
