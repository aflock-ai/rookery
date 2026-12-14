// Copyright 2021 The Witness Contributors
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

// Package material implements the v0.3 material attestor.
//
// v0.3 is a HARD CUT for production: the v0.3 attestor is the ONLY producer
// registered for the canonical "material" attestor name. The predicate type
// is bumped to "https://aflock.ai/attestations/material/v0.3" and the
// per-file subjects emitted by v0.1 are replaced with a single deterministic
// RFC 6962 Merkle root over the input file set. The per-file (path, digest)
// pairs use inline leaves in generic library constructors. WithCompactInventory
// replaces nonempty inline details with an omitted or detached inventory reference.
// The Merkle root, tree size, and algorithm constants remain unchanged.
//
// Historical v0.1 attestations remain verify-only via the LegacyDecoder
// (see legacy.go), registered under the distinct attestor name
// "material-v0.1" and predicate URI .../material/v0.1. The decoder refuses
// Attest() so it cannot be invoked as a producer.
//
// # Leaf encoding
//
// v0.3 clean break: each leaf commits to the file CONTENT only — the path
// is NOT part of the leaf hash. Path authentication comes from the DSSE
// signature over inline leaves or an exact-byte inventory reference, not from
// the Merkle commitment.
// The encoding is:
//
//	leafContent := file-digest-bytes   (RAW 32-byte sha256, not hex)
//
// The attestor pre-hashes:
//
//	leafHash := sha256(leafContent)
//
// and passes the resulting 32-byte digest to attestation/merkle.NewTree.
// The merkle wrapper then applies its own RFC 6962 §2.1 0x00 leaf prefix
// internally. Pre-hashing at the attestor keeps the leaf-encoding contract
// in the attestor module, where it can be locked down by tests — and lets
// us trivially share that encoding with the v0.3 product attestor so a
// material tree and a product tree over the same input list produce
// byte-identical roots (see the cross-coherence test in the test suite).
// Because the leaf binds content only, equal-digest files at different paths
// are deduped to one leaf at build time (see inclusionproof.DedupAndSortByDigest).
//
// # Why the leaf encoding MUST match the product attestor
//
// The verifiability story for v0.3 depends on a single canonical leaf
// encoding shared by both attestors. If two attestors over the same input
// list disagreed on leaf bytes, an inclusion proof rooted in one tree would
// not verify against a root sourced from the other, and consumers couldn't
// substitute one for the other in a chain. The cross-coherence test
// (TestV03_010_LeafFormatConsistencyWithProduct) is the spec lock for that
// invariant: do not change leaf encoding here without changing it in the
// product attestor in the same commit.
package material

import (
	"crypto"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/file"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/merkle"
	inclusionproof "github.com/aflock-ai/rookery/plugins/attestors/inclusion-proof"
	"github.com/invopop/jsonschema"
)

// detectorYAML is the attestor's OUTPUT contract (predicate type, run type,
// subjects, back-refs, the companion manifest envelope), registered so the
// catalog's static gate can check it against the live interfaces. It carries
// no detection gate: material is always on (see always_on in the file).
//
//go:embed detector.yaml
var detectorYAML []byte

// cryptoSha256 is the DigestSet key the v0.3 attestor uses to publish the
// Merkle root. Pulled out as a package-level value so the Subjects() and
// BackRefs() paths can't drift on the key shape — both must hand back the
// same algorithm identifier or downstream subject equality breaks.
var cryptoSha256 = crypto.SHA256

const (
	// Name is the registry name for the material attestor. Unchanged
	// across versions so CLI flags, presets, and policy step lookups
	// keep working — only the predicate type version changed.
	Name = "material"

	// Type is the v0.3 predicate type URI. The bump from v0.1 signals a
	// breaking change in BOTH subject semantics (per-file → tree) AND
	// predicate shape (per-file map → merkle root + constants). v0.3 is
	// the only producer registered under the "material" name; v0.1 is
	// supported verify-only via the LegacyDecoder in legacy.go.
	Type = "https://aflock.ai/attestations/material/v0.3"

	// TypeV04 is the same body plus signed read conflicts
	// (docs/design/planned/trace-material-read-conflicts.md, 8.1). A run emits
	// it only under --attestor-material-sign-conflicts (WithSignConflicts).
	TypeV04 = attestation.MaterialTypeV04

	// RunType is unchanged from v0.1: the attestor still records the
	// state of the working directory before the build step runs.
	RunType = attestation.MaterialRunType

	// HashAlgorithm is the only algorithm v0.3 emits. Embedded in the
	// predicate so verifiers can reject any predicate that claims
	// something else — defense against hash-algorithm-confusion proof
	// forgery (see attestation/merkle package doc).
	HashAlgorithm = "sha256"

	// Construction is the tree construction identifier. v0.3 uses RFC
	// 6962 §2.1 exclusively (the algorithm implemented by the
	// attestation/merkle wrapper). Embedded for the same reason as
	// HashAlgorithm.
	Construction = "RFC6962"

	// TreeSubjectName is the single in-toto subject key emitted by the
	// v0.3 attestor. Mirrors the product attestor's "tree:products" so
	// consumers can pattern-match on a stable prefix.
	TreeSubjectName = "tree:materials"
)

// Compile-time interface checks. Any drift here is a build break, not a
// runtime failure.
var (
	_ attestation.Attestor   = &Attestor{}
	_ attestation.Subjecter  = &Attestor{}
	_ attestation.Materialer = &Attestor{}
	_ attestation.BackReffer = &Attestor{}
	_ MaterialAttestor       = &Attestor{}

	// The detached-manifest contract. Both are checked here so that a
	// signature change in attestation/ breaks the build rather than silently
	// turning the type assertions in workflow.run and Collection.HydrateManifests
	// into no-ops — a companion that stops being emitted, or a manifest that
	// stops being resolved, would otherwise look exactly like "nothing to do".
	_ attestation.CompanionExporter = &Attestor{}
	_ attestation.CompanionTyper    = &Attestor{}
	_ attestation.ManifestHydrator  = &Attestor{}
)

// MaterialAttestor is the consumer-facing interface preserved across the
// v0.1 → v0.3 cut. slsa and link attestors type-assert this when they walk
// completed attestors; keeping the interface intact means those callers
// don't need to know which predicate version produced the data.
type MaterialAttestor interface {
	// Attestor
	Name() string
	Type() string
	RunType() attestation.RunType
	Attest(ctx *attestation.AttestationContext) error

	// Materialer — still returns the per-file (path → DigestSet) map so
	// downstream attestors (slsa, link) can enumerate materials. The
	// per-file data is NOT in the signed predicate anymore, but it is
	// available in memory for the duration of the run.
	Materials() map[string]cryptoutil.DigestSet
}

func init() {
	// v0.3 is a hard cut for production: only the v0.3 attestor is
	// registered under the canonical "material" name. The verify-only
	// v0.1 decoder lives in legacy.go and registers separately under
	// the "material-v0.1" name + .../material/v0.1 predicate URI.
	attestation.RegisterAttestationWithTypes(Name, []string{Type, TypeV04}, RunType, func() attestation.Attestor {
		return New()
	}, configOptions()...)
	detection.Register(Name, detectorYAML)
}

// Option configures the attestor at construction time. Kept as a typed
// function alias so future configuration knobs can be added without
// breaking the New() signature.
type Option func(*Attestor)

// Attestor is the v0.3 material attestor.
//
// The exported fields below are what gets marshaled into the signed
// predicate. Everything else — including the per-file leaf list — lives
// only in memory and the sidecar.
type Attestor struct {
	// MerkleRoot is the lowercase hex encoding of the RFC 6962 Merkle
	// root over the material set's leaves. Always 64 hex chars
	// (sha256). An empty material set still has a deterministic root
	// (sha256 of the empty string per RFC 6962 §2.1), so this field is
	// never empty in a successfully-attested predicate.
	MerkleRoot string `json:"merkleRoot"`

	// TreeSize is the leaf count of the tree. Zero is valid (empty
	// material set).
	TreeSize uint64 `json:"treeSize"`

	// HashAlgorithmField pins the algorithm verifiers must use. v0.3
	// only ever emits "sha256". Embedded in the signed predicate so a
	// verifier that finds anything else can refuse the predicate up
	// front rather than failing later at the proof-check layer.
	HashAlgorithmField string `json:"hashAlgorithm"`

	// ConstructionField pins the tree construction. v0.3 only ever
	// emits "RFC6962". Same hardening rationale as HashAlgorithmField.
	ConstructionField string `json:"construction"`

	// ManifestUploaded records whether the producer published this tree's
	// leaves as a detached manifest object (see manifest.go). A POINTER, and
	// the three-way distinction is the whole point:
	//
	//   true  — published; a consumer that cannot resolve it has a finding.
	//   false — a SIGNED statement that the producer chose not to publish.
	//   nil   — no such key in the predicate. This is how a pre-change
	//           producer looks, and it is also how a stripped field looks.
	//           Readers MUST NOT collapse nil into false: absence means
	//           "legacy shape, decide from leaves", never "not uploaded".
	//
	// A new-shape producer always sets this (see finishManifestRef), so the
	// key is always present on anything minted after this change. It is left
	// nil when decoding an older predicate so a round-trip cannot fabricate a
	// claim the signer never made.
	ManifestUploaded *bool `json:"manifestUploaded,omitempty"`

	// Manifest references the detached leaf manifest BY CONTENT DIGEST.
	//
	// Emitted unconditionally by a new-shape producer — including when
	// ManifestUploaded is false. It costs ~120 bytes and is what lets a
	// manifest arriving by any later route (a companion file, a bundle, an
	// Archivista subject walk) be bound to this exact envelope. A URL would
	// not do: Archivista may serve the object from any path, so the envelope
	// names the content, not a location.
	Manifest         *ManifestRef             `json:"manifest,omitempty"`
	Inventory        *fileinventory.Reference `json:"inventory,omitempty"`
	compactInventory bool
	retainInventory  bool
	// inlineBudgetSet selects the inline-or-detached representation
	// (WithInlineInventoryBytes); inlineInventoryBytes is its byte budget.
	inlineBudgetSet      bool
	inlineInventoryBytes int
	captureMode          string
	inventoryBytes       []byte

	// emitManifest is the producer-side opt-in set by WithManifest. It
	// governs only what a RUNNING attestor emits; it is never decoded from a
	// predicate. Not marshaled.
	emitManifest bool

	// leaves carries the per-file (path, fileDigest, leafHash) triples
	// that built the tree. JSON-elided with "-" so the signed
	// predicate stays compact — the data lives in the sidecar
	// instead. Kept in memory so Materials() and the sidecar writer
	// can both access it.
	leaves []MaterialLeaf `json:"-"`

	// materials is the raw (path → DigestSet) walk output, preserved
	// for the Materialer interface. Indexed by the OS-native path key
	// the walker produced; consumers that need a portable form can
	// use the leaves slice instead. Not marshaled.
	materials map[string]cryptoutil.DigestSet `json:"-"`

	// bindings are the --attestor-material-bind specs and bound their
	// digests, taken in the material phase (see bind.go, #9946).
	bindings []binding                       `json:"-"`
	bound    map[string]cryptoutil.DigestSet `json:"-"`
	// walkFallback is the pre-run workspace walk taken in trace mode when the
	// trace provider settles input coverage only after the run
	// (attestation.TraceInputFallback). Finalize commits it if the trace's
	// inputs turn out incomplete; otherwise it is discarded.
	walkFallback map[string]cryptoutil.DigestSet `json:"-"`

	// conflicts are the signed read conflicts: paths the step read with
	// several contents, which have no leaf. Set by a traced run's Finalize
	// under signConflicts (readConflicts) and validated on decode.
	conflicts []attestation.MaterialConflict

	// signConflicts is --attestor-material-sign-conflicts: sign the trace's
	// read conflicts in the v0.4 conflicts list, and type every body
	// material/v0.4. Off, a disputed path keeps command-run's synthetic
	// digest as its leaf under v0.3 (#13354). Opt-in because every v0.3 pin
	// refuses a body that signs a conflict (design 9.2, 11 Decided 2), and a
	// traced Go build always signs some (11.5, #25501).
	signConflicts bool
}

// MaterialConflicts implements attestation.MaterialConflicter.
func (a *Attestor) MaterialConflicts() map[string][]cryptoutil.DigestSet {
	return attestation.MaterialConflictMap(a.conflicts)
}

// MaterialLeaf is one (path, file-digest, leaf-hash) triple. The leaf
// hash is the pre-hashed input fed into the merkle wrapper — exposing it
// in the sidecar lets verifiers recompute the tree without reimplementing
// the leaf encoding.
type MaterialLeaf struct {
	// Path is the forward-slash-normalized relative path to the
	// material file. Always uses '/' regardless of the OS that ran
	// the attestor, so the root is portable.
	Path string `json:"path"`

	// FileDigest is the lowercase hex sha256 of the file's contents.
	// 64 hex chars. NOT the leaf hash — the leaf hash is computed
	// from (path, this digest) below.
	FileDigest string `json:"fileDigest"`

	// LeafHash is the lowercase hex sha256 of the RAW file-digest bytes
	// (content only — the path is NOT part of the leaf hash in v0.3).
	// 64 hex chars. This is the value passed to merkle.NewTree as a
	// 32-byte leaf (after hex-decoding).
	LeafHash string `json:"leafHash"`
}

// New constructs a legacy-inline Attestor. Options are applied in order.
func New(opts ...Option) *Attestor {
	a := &Attestor{}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) RunType() attestation.RunType { return RunType }

// WithSignConflicts turns on --attestor-material-sign-conflicts.
func WithSignConflicts(on bool) Option {
	return func(a *Attestor) { a.signConflicts = on }
}

// Type is material/v0.4 when the attestor signs conflicts, whether or not this
// run had any: a release that pins v0.4 to require a conflict-aware producer
// must not refuse its clean runs, and GA cilock v4.15.0 carries the alias that
// lets a v0.3 pin read a conflict-free v0.4 body (#22656; design 11.7). A
// decoded body that carries conflicts is v0.4 too. Otherwise v0.3.
func (a *Attestor) Type() string {
	if a.signConflicts || len(a.conflicts) > 0 {
		return TypeV04
	}
	return Type
}

// Schema describes what this attestor SIGNS, so it reflects the predicate
// type MarshalJSON and UnmarshalJSON share rather than the Attestor struct.
// Reflecting Attestor — where `leaves` is `json:"-"` — published a schema with
// additionalProperties:false that omitted the leaves array every v0.3
// predicate inlines, so every real material attestation failed validation
// against its own declared schema (product/v0.3 had the identical drift). One
// definition of the signed body, used by all three, is what keeps them from
// drifting again; the catalog harness validates a minted predicate against
// this schema on every run.
func (a *Attestor) Schema() *jsonschema.Schema {
	return fileinventory.ParentSchema(jsonschema.Reflect(&predicate{}), "material")
}

// Attest walks the working directory, builds a Merkle tree over the
// recorded materials, and stores the root + size on the attestor. The
// walk uses the same RecordArtifacts call the v0.1 attestor used — only
// the post-processing changed.
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	// Trace-mode short-circuit: the material attestor runs in the
	// MaterialRunType phase, BEFORE the command-run trace executes.
	// In trace mode the canonical inputs come from the trace
	// (processes[].openedfiles, exposed via CaptureProbe.TraceInputs).
	// Walking the working dir here would do ~1.2 s of disk I/O whose
	// results are about to be superseded — skip it. Materials map
	// remains empty; downstream attestors that consume ctx.Materials()
	// (slsa, link) should be explicitly enabled with --capture-mode=walk
	// when their data is needed.
	// Resolve capture mode. Material runs in MaterialRunType, BEFORE
	// command-run completes, so ResolveCaptureMode's `completed` list
	// has no CaptureProbe yet. The `registered` list does (command-run
	// is in there with tracing intent), which is enough for the auto-
	// or trace-mode short-circuit. We don't need the probe handle —
	// data lands on command-run's processes[] later and product picks
	// it up. We just skip the expensive walk here.
	resolved, _, err := attestation.ResolveMaterialCaptureMode(
		ctx.CaptureMode(), ctx.CompletedAttestors(), ctx.RegisteredAttestors())
	if err != nil {
		return fmt.Errorf("material attestor: %w", err)
	}
	a.captureMode = "walk"
	// Bound files are hashed now, in both modes: this is the last point
	// before the wrapped command can change them.
	if err := a.hashBindings(ctx); err != nil {
		return fmt.Errorf("material attestor: %w", err)
	}

	if resolved == attestation.CaptureTrace {
		return a.attestTracePlaceholder(ctx)
	}

	// Walk mode (default + auto-when-trace-unavailable). Same walk
	// semantics as v0.1: no include/exclude globs (material attestor
	// captures the entire workdir pre-build), no tracing overlay
	// (tracing data only matters for products).
	mats, err := a.walkWorkdir(ctx)
	if err != nil {
		return err
	}
	return a.commitWalk(mats, "material attestor")
}

// attestTracePlaceholder is Attest in trace mode: the inputs arrive in
// Finalize, so it commits an empty placeholder now and, when the tracer may
// not see every input, takes the walk Finalize falls back to.
func (a *Attestor) attestTracePlaceholder(ctx *attestation.AttestationContext) error {
	if attestation.TraceNeedsWalkFallback(ctx.CompletedAttestors(), ctx.RegisteredAttestors()) {
		mats, err := a.walkWorkdir(ctx)
		if err != nil {
			return err
		}
		a.walkFallback = mats
	}
	// Emit an empty Merkle tree (RFC 6962 §2.1: empty input → sha256
	// of empty string) so verifiers expecting the attestation type
	// still find a well-formed structure.
	a.materials = map[string]cryptoutil.DigestSet{}
	// A non-nil EMPTY slice, not nil: this placeholder is a produced
	// (authoritative-empty) commitment and must marshal as "leaves":[],
	// exactly as before. nil is reserved for a predicate decoded without
	// the key — see MarshalJSON.
	a.leaves = []MaterialLeaf{}
	emptyTree, treeErr := merkle.NewTree(nil)
	if treeErr != nil {
		return fmt.Errorf("material attestor: empty tree: %w", treeErr)
	}
	a.MerkleRoot = hex.EncodeToString(emptyTree.Root())
	a.TreeSize = emptyTree.Size()
	a.HashAlgorithmField = HashAlgorithm
	a.ConstructionField = Construction
	return a.finishManifestRef()
}

// walkWorkdir records every file under the working directory.
func (a *Attestor) walkWorkdir(ctx *attestation.AttestationContext) (map[string]cryptoutil.DigestSet, error) {
	mats, err := file.RecordArtifacts(
		ctx.WorkingDir(),
		nil,
		ctx.Hashes(),
		map[string]struct{}{},
		false,
		map[string]bool{},
		ctx.DirHashGlob(),
		nil,
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("material attestor: record artifacts: %w", err)
	}
	return mats, nil
}

// commitWalk makes a walked set (plus the bound files) the material tree.
func (a *Attestor) commitWalk(mats map[string]cryptoutil.DigestSet, where string) error {
	if err := a.mergeBound(mats); err != nil {
		return fmt.Errorf("%s: %w", where, err)
	}

	a.materials = mats
	leaves, err := buildLeaves(mats)
	if err != nil {
		return fmt.Errorf("%s: build leaves: %w", where, err)
	}
	a.leaves = leaves

	// Decode leaf hex back to raw 32-byte digests for the merkle
	// wrapper. Pre-hashing in buildLeaves keeps the encoding contract
	// in ONE place (this file) but the wrapper insists on raw bytes.
	leafDigests, err := decodeLeafHashes(a.leaves)
	if err != nil {
		return fmt.Errorf("%s: decode leaf hashes: %w", where, err)
	}

	tree, err := merkle.NewTree(leafDigests)
	if err != nil {
		return fmt.Errorf("%s: build merkle tree: %w", where, err)
	}

	a.MerkleRoot = hex.EncodeToString(tree.Root())
	a.TreeSize = tree.Size()
	a.HashAlgorithmField = HashAlgorithm
	a.ConstructionField = Construction
	a.captureMode = "walk"

	return a.finishManifestRef()
}

// Finalize implements attestation.Finalizer. In trace mode the
// pre-execute walk was skipped (TreeSize=0 placeholder) because the
// canonical input set lives on the command-run trace which hadn't
// run yet. Now that every attestor has completed, fetch the trace
// inputs and build the real materials tree. This makes the
// material/v0.3 attestation self-contained: a verifier reading just
// the material section gets the full input digest set, derived from
// the kernel-mediated read-tap rather than a racy walk.
func (a *Attestor) Finalize(ctx *attestation.AttestationContext) error {
	// Resolve auto-mode → trace if any completed attestor can supply.
	// Don't gate on raw ctx.CaptureMode() — auto resolves dynamically.
	resolved, probe, err := attestation.ResolveMaterialCaptureMode(
		ctx.CaptureMode(), ctx.CompletedAttestors(), ctx.RegisteredAttestors())
	if a.walkFallback != nil && a.TreeSize == 0 {
		// The trace provider settled its input coverage only now. Incomplete
		// inputs (auto resolves to walk; an explicit trace request errors):
		// commit the walk taken before the run, labelled walk. Not an error
		// return: the walk is a whole record, and a Finalize error fails this
		// attestor and with it the run (attestation/context.go, RunAttestors).
		// Complete: the walk is discarded below.
		fallback := a.walkFallback
		a.walkFallback = nil
		if err != nil || resolved != attestation.CaptureTrace {
			return a.commitWalk(fallback, "material attestor finalize")
		}
	}
	if err != nil || resolved != attestation.CaptureTrace || probe == nil {
		// Walk mode or no provider — Attest already populated the tree
		// (or left it empty if trace was supposed to provide).
		return nil //nolint:nilerr // resolve-failure is non-fatal here; Finalize is best-effort upgrade from walk to trace
	}
	if a.TreeSize != 0 {
		// Walk path also ran (unusual). Don't overwrite its tree.
		return nil
	}

	entries, disputed := a.traceReads(probe)
	// A step whose every read is disputed still has something to sign: its
	// conflicts. Returning here would leave the placeholder's "read nothing".
	if len(entries) == 0 && len(a.bound) == 0 && len(disputed) == 0 {
		return nil
	}
	return a.commitTraceReads(entries, disputed)
}

// commitTraceReads builds the material set from the trace's inputs, the bound
// files and the disputed reads, and commits it.
func (a *Attestor) commitTraceReads(entries map[string]attestation.CaptureEntry, disputed map[string][]attestation.CaptureEntry) error {
	mats := make(map[string]cryptoutil.DigestSet, len(entries)+len(a.bound))
	for path, e := range entries {
		ds, err := cryptoutil.NewDigestSet(e.Digest)
		if err != nil {
			continue
		}
		mats[path] = ds
	}
	if err := a.mergeBound(mats); err != nil {
		return fmt.Errorf("material attestor finalize: %w", err)
	}
	conflicts, err := readConflicts(disputed, mats)
	if err != nil {
		return fmt.Errorf("material attestor finalize: %w", err)
	}
	a.conflicts = conflicts
	return a.commitTrace(mats)
}

// traceReads returns the trace's inputs and, under signConflicts, its
// disputed reads. TraceInputs still lists a disputed path with the synthetic
// digest (#13354); under signConflicts the conflict replaces that leaf, so the
// path leaves the inputs.
func (a *Attestor) traceReads(probe attestation.CaptureProbe) (map[string]attestation.CaptureEntry, map[string][]attestation.CaptureEntry) {
	entries := probe.TraceInputs()
	tc, ok := probe.(attestation.TraceInputConflicter)
	if !ok || !a.signConflicts {
		return entries, nil
	}
	disputed := tc.TraceInputConflicts()
	if len(disputed) == 0 {
		return entries, disputed
	}
	entries = maps.Clone(entries)
	for path := range disputed {
		delete(entries, path)
	}
	return entries, disputed
}

// unexplainedConflictSource is the source of a conflict the trace's reads
// produced and nothing explains (command-run's read-tap label).
const unexplainedConflictSource = "trace-readtap"

// readConflicts turns the trace's disputed reads into the signed conflict list
// (design 4.1). The material tree commits to sha256 only, so a path is
// disputed when its reads carry two or more distinct sha256 values; a path
// whose reads agree on sha256 is one ordinary material. A bound file at a
// disputed path is one more content observed there and joins the conflict
// instead of standing beside it as a leaf, and it makes the conflict
// unexplained: the path held a content the step was given (11 Decided 4).
func readConflicts(disputed map[string][]attestation.CaptureEntry, mats map[string]cryptoutil.DigestSet) ([]attestation.MaterialConflict, error) {
	if len(disputed) == 0 {
		return nil, nil
	}
	out := make([]attestation.MaterialConflict, 0, len(disputed))
	for path, es := range disputed {
		bound, isBound := mats[path]
		digests, src, err := conflictContents(path, es, bound, isBound)
		if err != nil {
			return nil, err
		}
		switch len(digests) {
		case 0:
			// Dropping the path would hide it (design section 3).
			return nil, fmt.Errorf("read conflict on %s: no read is listed", path)
		case 1:
			mats[path] = cryptoutil.DigestSet{{Hash: crypto.SHA256}: digests[0]}
		default:
			delete(mats, path)
			sort.Strings(digests)
			out = append(out, attestation.MaterialConflict{Path: inclusionproof.NormalizePath(path), FileDigests: digests, Source: src})
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	// The verifier refuses each of these at decode; refusing here keeps an
	// unverifiable body from being signed.
	if err := attestation.ValidateMaterialConflicts(out); err != nil {
		return nil, err
	}
	if err := attestation.ValidateMaterialConflictLeaves(out, func(yield func(string) bool) {
		for p := range mats {
			if !yield(inclusionproof.NormalizePath(p)) {
				return
			}
		}
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// conflictContents returns the distinct sha256 contents observed at one
// disputed path and the conflict's one source. The tree commits to sha256
// only, so a read without one cannot be shown to agree with the others: no
// leaf and no conflict can say what the step consumed, and it refuses. Entries
// that disagree on source explain nothing, whatever their order. A bound file
// is one more content, and makes the conflict unexplained.
func conflictContents(path string, es []attestation.CaptureEntry, bound cryptoutil.DigestSet, isBound bool) ([]string, string, error) {
	var digests []string
	add := func(d string) {
		if !slices.Contains(digests, d) {
			digests = append(digests, d)
		}
	}
	src := ""
	for i, e := range es {
		d := e.Digest["sha256"]
		if d == "" {
			return nil, "", fmt.Errorf("read conflict on %s: a read carries no sha256 digest", path)
		}
		add(d)
		switch {
		case i == 0:
			src = e.Source
		case e.Source != src:
			src = unexplainedConflictSource
		}
	}
	if isBound {
		if d := extractSha256(bound); d != "" {
			add(d)
		}
		if attestation.ExplainedMaterialConflictSource(src) {
			src = unexplainedConflictSource
		}
	}
	return digests, src, nil
}

// commitTrace commits the trace-derived inputs as the material tree.
func (a *Attestor) commitTrace(mats map[string]cryptoutil.DigestSet) error {
	a.materials = mats

	leaves, err := buildLeaves(mats)
	if err != nil {
		return fmt.Errorf("material attestor finalize: build leaves: %w", err)
	}
	a.leaves = leaves

	leafDigests, err := decodeLeafHashes(a.leaves)
	if err != nil {
		return fmt.Errorf("material attestor finalize: decode leaves: %w", err)
	}
	tree, err := merkle.NewTree(leafDigests)
	if err != nil {
		return fmt.Errorf("material attestor finalize: build tree: %w", err)
	}
	a.MerkleRoot = hex.EncodeToString(tree.Root())
	a.TreeSize = tree.Size()
	a.captureMode = "trace"
	return a.finishManifestRef()
}

// buildLeaves turns the walker output into the canonical deduped leaf
// list. v0.3 leaf encoding binds CONTENT only (the path was removed from
// the leaf hash — see inclusionproof.LeafHash), so two distinct paths
// sharing a digest would emit byte-identical leaves that the RFC6962
// wrapper does NOT collapse (its CVE-2012-2459 defense). To keep the
// producer root equal to any digest-only reconstruction (Archivista
// discovery / VerifyInlineLeaves), equal digests are deduped to a single
// leaf here, via the one shared helper that BuildSidecar and
// product.buildTree also route through. The surviving leaf keeps the
// lexicographically-smallest forward-slash-normalized path so the root is
// portable and the inline-leaf JSON is byte-stable run-to-run.
func buildLeaves(mats map[string]cryptoutil.DigestSet) ([]MaterialLeaf, error) {
	entries := make([]inclusionproof.LeafEntry, 0, len(mats))
	for path, ds := range mats {
		digest := extractSha256(ds)
		normalized := inclusionproof.NormalizePath(path)
		entries = append(entries, inclusionproof.LeafEntry{Path: normalized, DigestHex: digest})
	}
	entries = inclusionproof.DedupAndSortByDigest(entries)

	out := make([]MaterialLeaf, 0, len(entries))
	for _, e := range entries {
		// inclusionproof.LeafHash is the single canonical leaf encoder
		// shared with the product attestor. It validates that the
		// fileDigestHex is a real 32-byte sha256 — material rejects
		// files lacking a sha256 (e.g., sockets, broken symlinks)
		// rather than silently building a tree over a defensive empty
		// digest. The v0.3 contract is that every leaf is anchored to
		// a real artifact digest.
		leafBytes, err := inclusionproof.LeafHash(e.Path, e.DigestHex)
		if err != nil {
			return nil, fmt.Errorf("material %q: %w", e.Path, err)
		}
		out = append(out, MaterialLeaf{
			Path:       e.Path,
			FileDigest: e.DigestHex,
			LeafHash:   hex.EncodeToString(leafBytes),
		})
	}
	return out, nil
}

// extractSha256 returns the hex sha256 from a DigestSet, or "" if there
// is none. The DigestSet may also carry sha1, gitoid, dirhash, etc., but
// the merkle tree commits to sha256 only — that's the algorithm the
// wrapper supports and the only one we publish in the predicate.
func extractSha256(ds cryptoutil.DigestSet) string {
	for dv, d := range ds {
		// Skip gitoid and dirhash entries: they aren't a raw
		// content sha256 of the file bytes, even when their hash
		// field is crypto.SHA256.
		if dv.GitOID || dv.DirHash {
			continue
		}
		if dv.Hash == crypto.SHA256 {
			return d
		}
	}
	return ""
}

// computeLeafHashHex is a test-only convenience wrapper over the
// canonical inclusionproof.LeafHash, so TestV03_010 can call a free
// function. Production code uses inclusionproof.LeafHash directly in
// buildLeaves (which propagates errors instead of swallowing them).
//
// Returns "" on error.
func computeLeafHashHex(path, fileDigestHex string) string {
	b, err := inclusionproof.LeafHash(path, fileDigestHex)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(b)
}

// decodeLeafHashes turns the hex leaf hashes from the in-memory leaves
// slice back into the raw 32-byte slices the merkle wrapper wants.
// Validates length so a malformed leaf is caught before it confuses the
// wrapper's index math.
func decodeLeafHashes(leaves []MaterialLeaf) ([][]byte, error) {
	out := make([][]byte, len(leaves))
	for i, l := range leaves {
		raw, err := hex.DecodeString(l.LeafHash)
		if err != nil {
			return nil, fmt.Errorf("leaf %d (%s): %w", i, l.Path, err)
		}
		if len(raw) != merkle.HashSize {
			return nil, fmt.Errorf("leaf %d (%s): hash length %d, want %d", i, l.Path, len(raw), merkle.HashSize)
		}
		out[i] = raw
	}
	return out, nil
}

// MarshalJSON serializes the four commitment scalars plus the two additive
// detached-manifest fields. The materials map has a json:"-" tag and is never
// emitted; the leaves are emitted through the shared `predicate` type below, so
// MarshalJSON and UnmarshalJSON cannot drift and the wire shape stays a stable,
// documented contract independent of struct-field reordering.
func (a *Attestor) MarshalJSON() ([]byte, error) {
	// A modern inventory reference always suppresses inline leaves, including
	// verified leaves installed by hydration. Generic constructors stay inline.
	//
	// Three states, and the encoding must keep all three apart:
	//   - has materials   -> "leaves":[...]
	//   - zero materials  -> "leaves":[]   (authoritative empty)
	//   - no leaves field -> key ABSENT    (leaf-less: detached or legacy)
	// a.leaves is nil ONLY for the third: every producing path installs a
	// non-nil slice (buildLeaves, setLeaves, and the trace-mode placeholder in
	// Attest), so a nil here means the predicate was DECODED without the key.
	// Re-emitting it as "leaves":[] would turn a detached predicate into an
	// authoritative-empty one on the way back out — a re-signed copy would
	// then skip manifest resolution and hide every artifactsFrom edge the
	// manifest carries. The empty-but-present case is equally load-bearing in
	// the other direction: it is a SIGNED commitment that the step consumed
	// nothing (e.g. a build in an isolated workingdir), which the engine must
	// trust rather than fail closed on; with omitempty it would serialize
	// identically to a leaf-less attestation (vacuous-pass defense, #189).
	var leaves *[]MaterialLeaf
	if a.leaves != nil && a.Inventory == nil {
		ls := a.leaves
		leaves = &ls
	}
	return json.Marshal(predicate{
		MerkleRoot:         a.MerkleRoot,
		TreeSize:           a.TreeSize,
		HashAlgorithmField: a.HashAlgorithmField,
		ConstructionField:  a.ConstructionField,
		ManifestUploaded:   a.ManifestUploaded,
		Manifest:           a.Manifest,
		Leaves:             leaves,
		Inventory:          a.Inventory,
		Conflicts:          a.conflicts,
	})
}

// predicate is the single definition of the signed v0.3 body, shared by
// MarshalJSON and UnmarshalJSON so the two cannot drift. (Previously each
// side declared its own anonymous struct.)
//
// manifestUploaded and manifest are additive on v0.3 — deliberately NOT a
// version bump. A bump would touch every exact-URI consumer: the shipped
// policies that pin material/v0.3 by type, judge-api's exact-URI parser
// registry, the attestor-tuple tables mirrored in the platform and the edge,
// the inclusion bridge, the catalog and the tool docs. Go, the edge evaluator
// and the platform parsers all ignore unknown keys, and `leaves` was already
// optional to the parser, so additive fields touch none of them.
type predicate struct {
	MerkleRoot         string                   `json:"merkleRoot"`
	TreeSize           uint64                   `json:"treeSize"`
	HashAlgorithmField string                   `json:"hashAlgorithm"`
	ConstructionField  string                   `json:"construction"`
	ManifestUploaded   *bool                    `json:"manifestUploaded,omitempty"`
	Manifest           *ManifestRef             `json:"manifest,omitempty"`
	Leaves             *[]MaterialLeaf          `json:"leaves,omitempty"`
	Inventory          *fileinventory.Reference `json:"inventory,omitempty"`

	// Conflicts is material/v0.4's signed list of paths read with several
	// contents. Honoured on either type URI: it can only make a verifier
	// refuse more.
	Conflicts []attestation.MaterialConflict `json:"conflicts,omitempty"`
}

// UnmarshalJSON reads the four exported scalar fields. Materials and
// leaves are not reconstructed — they live in the sidecar.
func (a *Attestor) UnmarshalJSON(data []byte) error {
	aux := predicate{}
	if err := fileinventory.DecodeParent(data, "material", &aux); err != nil {
		return err
	}
	if err := attestation.ValidateMaterialConflicts(aux.Conflicts); err != nil {
		return err
	}
	if aux.Leaves != nil {
		if err := attestation.ValidateMaterialConflictLeaves(aux.Conflicts, leafPaths(*aux.Leaves)); err != nil {
			return err
		}
	}
	// Reset EVERYTHING before installing the new predicate. An Attestor may be
	// decoded into more than once, and every field below — the commitment
	// scalars, the manifest fields, the leaves and the DERIVED materials map —
	// must describe THIS predicate only. Without this, a leaf-less (detached
	// or withheld) predicate decoded after an inline one would keep the
	// previous predicate's materials, and artifactsFrom would be satisfied by
	// digests this predicate never signed. emitManifest is producer-side
	// configuration, never decoded, and is the one thing kept.
	*a = Attestor{emitManifest: a.emitManifest, compactInventory: a.compactInventory, retainInventory: a.retainInventory, inlineBudgetSet: a.inlineBudgetSet, inlineInventoryBytes: a.inlineInventoryBytes}
	a.MerkleRoot = aux.MerkleRoot
	a.TreeSize = aux.TreeSize
	a.HashAlgorithmField = aux.HashAlgorithmField
	a.ConstructionField = aux.ConstructionField
	// Carried through verbatim, INCLUDING nil. A missing manifestUploaded key
	// must stay nil so ManifestState() can report "legacy shape" rather than
	// inventing an unsigned "false".
	a.ManifestUploaded = aux.ManifestUploaded
	a.Manifest = aux.Manifest
	a.Inventory = aux.Inventory
	a.conflicts = aux.Conflicts

	// Restore inline leaves and rehydrate the materials map so a verifier
	// loading this attestation from JSON can match artifactsFrom edges by
	// digest without a chain sidecar. A present "leaves" key (even empty) means
	// the materials are inline and authoritative; an absent key means the
	// attestation is leaf-less (suppressed / legacy v0.3) and the sidecar
	// fallback applies. HasInlineLeaves() distinguishes the two via a.leaves
	// being non-nil, so we keep an empty present set as a non-nil empty slice
	// — and an absent key leaves both leaves and materials at the nil the
	// reset above installed, so MarshalJSON re-emits the key exactly as
	// present or absent as it was decoded.
	if aux.Leaves != nil {
		a.setLeaves(*aux.Leaves)
	}
	return nil
}

// HasInlineLeaves reports whether this attestation committed its material
// leaves inline (a present "leaves" key, even when empty). The engine uses it
// to tell a signed empty-material commitment (trustworthy: the step provably
// consumed nothing) from a leaf-less attestation whose empty Materials() is
// merely unknown (the vacuous-pass surface that must fail closed under strict).
func (a *Attestor) HasInlineLeaves() bool { return a.Inventory == nil && a.leaves != nil }

// Materials returns the per-file (path → DigestSet) map. Preserved for
// the Materialer interface so slsa and link attestors keep working
// across the v0.1 → v0.3 cut. The data is NOT in the signed predicate;
// downstream attestors must consume it during the same run.
func (a *Attestor) Materials() map[string]cryptoutil.DigestSet {
	return a.materials
}

// VerifyInlineLeaves confirms the inline leaves reconstruct to the signed
// MerkleRoot. Callers MUST run this before trusting Materials() rehydrated
// from inline leaves for sidecar-free artifactsFrom chain verification — it
// guards against a signer (or bug) committing a root that doesn't match the
// leaves shipped. Returns nil when there are no inline leaves.
func (a *Attestor) VerifyInlineLeaves() error {
	if len(a.leaves) == 0 {
		return nil
	}
	// DoS cap BEFORE any O(N) allocation (the digests map / tree rebuild): a
	// crafted predicate must be rejected before it can force a large allocation.
	if len(a.leaves) > inclusionproof.MaxLeaves {
		return fmt.Errorf("material: inline leaves %d exceeds MaxLeaves=%d", len(a.leaves), inclusionproof.MaxLeaves)
	}
	digests := make(map[string]string, len(a.leaves))
	inline := make([]inclusionproof.InlineLeaf, 0, len(a.leaves))
	for _, lf := range a.leaves {
		digests[lf.Path] = lf.FileDigest
		inline = append(inline, inclusionproof.InlineLeaf{Path: lf.Path, FileDigest: lf.FileDigest, LeafHash: lf.LeafHash})
	}
	// Reject duplicate paths: BuildSidecar keys by path, so two signed leaves
	// sharing a path would silently collapse (last-writer-wins) and hide a leaf
	// from the reconstructed root. A conformant producer never emits duplicate
	// paths; an attacker-padded predicate must fail closed here, not silently.
	if len(digests) != len(a.leaves) {
		return fmt.Errorf("material: inline leaves contain duplicate paths (%d leaves, %d distinct paths)", len(a.leaves), len(digests))
	}
	// Accepts today's content-only leaves and the pre-#5559 path-bound leaves
	// still in Archivista; VerifyInlineRoot says why the two cannot be confused.
	if err := inclusionproof.VerifyInlineRoot(inline, a.MerkleRoot); err != nil {
		return fmt.Errorf("material: %w", err)
	}
	return nil
}

// Subjects returns the in-toto subject set. v0.3 emits exactly ONE
// subject — "tree:materials" — whose sha256 digest is the Merkle root.
// This is the change that lets v0.3 scale to large material sets
// without exploding Archivista's MySQL placeholder budget.
//
// Returns an empty map when the attestor has not been Attest'd yet OR
// the Attest call produced an empty material set with a zero root.
// Either way, callers should never see a partial subject.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	if a.MerkleRoot == "" {
		return map[string]cryptoutil.DigestSet{}
	}
	return map[string]cryptoutil.DigestSet{
		TreeSubjectName: {
			cryptoutil.DigestValue{Hash: cryptoSha256}: a.MerkleRoot,
		},
	}
}

// BackRefs mirrors Subjects: the tree subject is the canonical handle
// for cross-attestation lookup, so the single "tree:materials" entry is
// also the back-ref. This matches the planned reshape that the product
// attestor follows in #127 — both attestors now hand exactly one
// back-ref to Archivista per attestation, keyed on the tree root.
//
// An EMPTY tree is the exception, and note that the `MerkleRoot == ""` guard in
// Subjects does NOT catch it: the empty-tree path computes and stores a real
// root (the RFC 6962 empty-tree root, sha256("")). Every material-less step
// computes that same value, so as a back-reference it is an edge joining all of
// them into one clique — 1,923 such back-references across a 16,939-envelope
// production corpus. TreeSize is the sound discriminator.
//
// Subjects() still asserts the root: "this step provably consumed nothing" is a
// real claim and must stay distinguishable from an absent attestation. Only the
// graph EDGE is withheld.
func (a *Attestor) BackRefs() map[string]cryptoutil.DigestSet {
	if a.TreeSize == 0 {
		return map[string]cryptoutil.DigestSet{}
	}
	return a.Subjects()
}

// Leaves returns the in-memory leaf list. Exported so the cilock run
// sidecar hook (and downstream consumers of the in-process attestor
// state) can build the canonical inclusion-proof sidecar without
// re-reading any on-disk form. The single sidecar format is defined
// in plugins/attestors/inclusion-proof; this attestor does not
// duplicate that schema.
func (a *Attestor) Leaves() []MaterialLeaf {
	return a.leaves
}
