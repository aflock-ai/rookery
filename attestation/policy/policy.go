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

package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/demokey"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/signer"
	"github.com/aflock-ai/rookery/attestation/signer/kms"
	"github.com/aflock-ai/rookery/attestation/source"

	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
)

const PolicyPredicate = "https://aflock.ai/policy/v0.1"
const LegacyPolicyPredicate = "https://witness.testifysec.com/policy/v0.1"

// +kubebuilder:object:generate=true
type Policy struct {
	// Description is the policy's plain-language preamble, including its author's statement that the
	// plain-language descriptions in it match its rules. Documentation only.
	Description          string                         `json:"description,omitempty" jsonschema:"title=Description,description=Plain-language preamble of the policy (documentation only)"`
	Expires              metav1.Time                    `json:"expires" jsonschema:"title=Expires,description=Timestamp when this policy expires and should no longer be used for verification"`
	Roots                map[string]Root                `json:"roots,omitempty" jsonschema:"title=Root Certificates,description=Trusted root certificates keyed by a unique identifier"`
	TimestampAuthorities map[string]Root                `json:"timestampauthorities,omitempty" jsonschema:"title=Timestamp Authorities,description=Trusted timestamp authority certificates keyed by a unique identifier"`
	PublicKeys           map[string]PublicKey           `json:"publickeys,omitempty" jsonschema:"title=Public Keys,description=Trusted public keys keyed by their key ID"`
	Steps                map[string]Step                `json:"steps" jsonschema:"title=Steps,description=Verification steps that must be satisfied,required"`
	ExternalAttestations map[string]ExternalAttestation `json:"externalAttestations,omitempty" jsonschema:"title=External Attestations,description=Bare predicate DSSE envelopes (SLSA provenance, VSAs, cosign attestations) verified as first-class policy evidence"`

	// Additions is the menu of classes an agent may add to its own change with
	// a policy-addition/v0.1 attestation, and who may add each. Requires
	// policy predicate type PolicyPredicateV04; see waiver.go.
	Additions map[string]AdditionClass `json:"additions,omitempty" jsonschema:"title=Additions,description=Classes a policy-addition attestation may add to one change and who may add each. Requires policy predicate type https://aflock.ai/policy/v0.4."`

	// EvidenceCarry declares that the evidence of an earlier head of the same
	// change may stand for the pushed head (evidence_carry.go). The platform
	// that evaluates the release applies it; the engine does not.
	EvidenceCarry *EvidenceCarry `json:"evidenceCarry,omitempty" jsonschema:"title=Evidence carry,description=Lets the platform admit a head from an earlier head's evidence when its facts hold (documentation: docs/design/planned/rebase-carry.md)"`

	// HumanRequest is the release's one judge.humanrequest module: what needs a
	// person before an action (judge's docs/design/planned/human-request.md,
	// the human-request release section). It is signed with the policy and read
	// only by the human-request evaluator; nothing in this package reads it, so
	// it never admits or refuses a push. Allowed under every policy version: a
	// v0.1 reader that predates it ignores it, which is the right reading.
	HumanRequest *RegoPolicy `json:"humanRequest,omitempty" jsonschema:"title=Human Request,description=The release's one judge.humanrequest module. Read only by the human-request evaluator; the push verification never reads it."`

	// payloadVersion is the predicate version DecodePolicyEnvelope decoded
	// this policy under. Only the decoder sets it; it is never serialized.
	// Its zero value is policyVersionUnknown, never v0.2, so a Policy built
	// or decoded any other way (a struct literal, json.Unmarshal, a JSON
	// round trip) cannot carry v0.2 semantics: Verify refuses Step.About on
	// it (about-needs-policy-v0.2).
	payloadVersion policyVersion
}

// +kubebuilder:object:generate=true
type Root struct {
	Certificate   []byte   `json:"certificate" jsonschema:"title=Certificate,description=PEM-encoded root certificate"`
	Intermediates [][]byte `json:"intermediates,omitempty" jsonschema:"title=Intermediates,description=PEM-encoded intermediate certificates in the chain"`
	// LeafAlgorithms are the registry ids (cryptoutil.LookupAlgorithm) a
	// signing leaf chaining to this root may sign under (crypto-agility.md
	// §3.2, D-1). The leaf's scheme is the one id its key fits; none or
	// several refuses it. Empty keeps the scheme inferred from the leaf's key.
	// Roots only: a timestamp authority may not declare.
	LeafAlgorithms []string `json:"leafAlgorithms,omitempty" jsonschema:"title=Leaf algorithms,description=Registry ids of the signature algorithms a leaf under this root may sign with (e.g. ecdsa-p384-sha384); empty infers it from the leaf key"`
	// LeafExtKeyUsages are dotted-decimal extended key usage OIDs a signing
	// leaf chaining to this root may carry instead of codeSigning, such as
	// emailProtection on a PIV signature certificate
	// (docs/design/planned/cilock-piv-pki-roots.md §4.1). Empty keeps
	// codeSigning. Roots only: a timestamp authority may not declare.
	LeafExtKeyUsages []string `json:"leafExtKeyUsages,omitempty" jsonschema:"title=Leaf extended key usages,description=Dotted-decimal extended key usage OIDs a signing leaf under this root may carry instead of codeSigning (e.g. 1.3.6.1.5.5.7.3.4); empty requires codeSigning"`
}

// +kubebuilder:object:generate=true
type PublicKey struct {
	KeyID string `json:"keyid" jsonschema:"title=Key ID,description=Unique identifier for this public key (hash of the key material or KMS URI)"`
	Key   []byte `json:"key" jsonschema:"title=Key,description=PEM-encoded public key material"`
	// Algorithm is the registry id (cryptoutil.LookupAlgorithm) this key's
	// signatures are checked under, and the only input that picks the scheme
	// (crypto-agility.md §3.2, D-1). Empty keeps the scheme inferred from the
	// key type and the PEM Signature-Scheme header, as before.
	Algorithm string `json:"algorithm,omitempty" jsonschema:"title=Algorithm,description=Registry id of the signature algorithm this key verifies under (e.g. ecdsa-p256-sha256); empty infers it from the key"`
}

// publicKeyVerifier builds one publickeys entry's verifier. A declared
// algorithm is the only input that picks the scheme; without one the key type
// and the PEM Signature-Scheme header do, or the KMS provider for a KMS key
// with no embedded PEM.
func publicKeyVerifier(key PublicKey, isKMSKey bool, ko map[string][]func(signer.SignerProvider) (signer.SignerProvider, error)) (cryptoutil.Verifier, error) {
	if key.Algorithm == "" && Hardening().RequireDeclaredAlgorithms {
		return nil, fmt.Errorf("public key %s declares no algorithm, and hardening requires one", key.KeyID)
	}
	switch {
	case key.Algorithm != "" && len(key.Key) == 0:
		// A KMS provider verifies under the key's own spec, which the
		// policy cannot pin; only the embedded PEM can carry a declaration.
		return nil, fmt.Errorf("public key %s declares algorithm %q but has no embedded PEM to verify it with", key.KeyID, key.Algorithm)
	case key.Algorithm != "":
		return cryptoutil.NewVerifierFromPEMForAlgorithm(key.Algorithm, key.Key)
	case isKMSKey && len(key.Key) == 0:
		return kmsVerifier(key.KeyID, ko)
	default:
		return cryptoutil.NewVerifierFromPEM(key.Key)
	}
}

// PublicKeyVerifiers returns verifiers for each of the policy's embedded public keys grouped by the key's ID.
//
// A key whose ID is a KMS URI is verified against the PEM the policy embeds
// whenever it embeds one, offline: the policy is signed, so its PEM is the
// trust anchor, and verification never needs the KMS. Only a KMS key with no
// embedded PEM is verified through the KMS provider. Before, a reachable KMS
// provider (one `cilock verify --signer-kms-ref` sets up to sign the VSA) took
// precedence over the PEM, and every signature check went to the KMS Verify
// API, which a least-privilege signer role is not granted.
func (p Policy) PublicKeyVerifiers(ko map[string][]func(signer.SignerProvider) (signer.SignerProvider, error)) (map[string]cryptoutil.Verifier, error) {
	verifiers := make(map[string]cryptoutil.Verifier)
	for _, key := range p.PublicKeys {
		if Hardening().RejectDemoKey && key.KeyID == demokey.KeyID() {
			return nil, ErrDemoKeyTrusted{KeyID: key.KeyID}
		}
		isKMSKey := isKMSKeyID(key.KeyID)
		verifier, err := publicKeyVerifier(key, isKMSKey, ko)
		if err != nil {
			return nil, err
		}

		// A KMS key is named by its URI, which a hash of the public key bytes
		// never equals, so its verifier reports the policy's key ID and the
		// functionaries naming the URI match it (the KMS provider's verifier
		// already reports its URI). Any other key must be named by its own hash.
		if !isKMSKey {
			keyID, err := verifier.KeyID()
			if err != nil {
				return nil, err
			}
			if keyID != key.KeyID {
				return nil, ErrKeyIDMismatch{
					Expected: key.KeyID,
					Actual:   keyID,
				}
			}
		} else if len(key.Key) > 0 {
			verifier = kmsNamedVerifier{Verifier: verifier, keyID: key.KeyID}
		}

		verifiers[key.KeyID] = verifier
	}

	return verifiers, nil
}

// kmsNamedVerifier verifies against a KMS-named key's embedded PEM and reports
// the KMS URI as its key ID. Verify and Bytes are the PEM's, so a signature the
// embedded key did not make never passes, and threshold counting, which reads
// the key material through Bytes, still sees the one real key.
type kmsNamedVerifier struct {
	cryptoutil.Verifier
	keyID string
}

func (v kmsNamedVerifier) KeyID() (string, error) { return v.keyID, nil }

// isKMSKeyID reports whether keyID is a reference a registered KMS provider
// serves (awskms://, gcpkms://, ...).
func isKMSKeyID(keyID string) bool {
	for _, prefix := range kms.SupportedProviders() {
		if strings.HasPrefix(keyID, prefix) {
			return true
		}
	}
	return false
}

// kmsVerifier builds a verifier for ref through its KMS provider, applying
// the provider options in ko.
func kmsVerifier(ref string, ko map[string][]func(signer.SignerProvider) (signer.SignerProvider, error)) (cryptoutil.Verifier, error) {
	ksp := kms.New(kms.WithRef(ref), kms.WithHash("SHA256"))
	var vp signer.SignerProvider
	for _, opt := range ksp.Options {
		for _, setter := range ko[opt.ProviderName()] {
			if p, err := setter(ksp); err == nil {
				vp = p
			}
		}
	}
	if vp != nil {
		var ok bool
		ksp, ok = vp.(*kms.KMSSignerProvider)
		if !ok {
			return nil, fmt.Errorf("provided verifier provider is not a KMS verifier provider")
		}
	}
	verifier, err := ksp.Verifier(context.TODO())
	if err != nil {
		return nil, fmt.Errorf("failed to create kms verifier: %w", err)
	}
	return verifier, nil
}

type TrustBundle struct {
	Root          *x509.Certificate
	Intermediates []*x509.Certificate
	// LeafAlgorithms is the root's declaration (Root.LeafAlgorithms).
	LeafAlgorithms []string
	// LeafExtKeyUsages is the root's parsed Root.LeafExtKeyUsages.
	LeafExtKeyUsages []asn1.ObjectIdentifier
}

// TrustBundles returns the policy's x509 roots and intermediates grouped by
// the root's ID. It refuses a leaf algorithm the registry does not list or
// this binary cannot verify under, and, under RequireDeclaredAlgorithms, a
// root that declares none (D-2: refused when the policy loads).
func (p Policy) TrustBundles() (map[string]TrustBundle, error) {
	for id, root := range p.Roots {
		if len(root.LeafAlgorithms) == 0 && Hardening().RequireDeclaredAlgorithms {
			return nil, fmt.Errorf("root %s declares no leaf algorithms, and hardening requires them", id)
		}
		for _, alg := range root.LeafAlgorithms {
			a, ok := cryptoutil.LookupAlgorithm(alg)
			if !ok {
				return nil, fmt.Errorf("root %s: leaf algorithm: %w: %q", id, cryptoutil.ErrAlgorithmNotRegistered, alg)
			}
			if !a.Available() {
				return nil, fmt.Errorf("root %s: leaf algorithm %s is not available in this binary", id, alg)
			}
		}
	}
	return trustBundlesFromRoots(p.Roots)
}

// TimestampAuthorityTrustBundles refuses a timestamp authority that declares
// leaf algorithms: a token's signer is not checked under them, so the
// declaration would bind nothing.
func (p Policy) TimestampAuthorityTrustBundles() (map[string]TrustBundle, error) {
	for id, root := range p.TimestampAuthorities {
		if len(root.LeafAlgorithms) > 0 {
			return nil, fmt.Errorf("timestamp authority %s declares leaf algorithms, which only a root may", id)
		}
		if len(root.LeafExtKeyUsages) > 0 {
			return nil, fmt.Errorf("timestamp authority %s declares leaf extended key usages, which only a root may", id)
		}
	}
	return trustBundlesFromRoots(p.TimestampAuthorities)
}

func trustBundlesFromRoots(roots map[string]Root) (map[string]TrustBundle, error) {
	bundles := make(map[string]TrustBundle)
	for id, root := range roots {
		bundle := TrustBundle{LeafAlgorithms: root.LeafAlgorithms}
		var err error
		bundle.Root, err = cryptoutil.TryParseCertificate(root.Certificate)
		if err != nil {
			return bundles, err
		}
		if bundle.LeafExtKeyUsages, err = cryptoutil.ParseExtKeyUsageOIDs(root.LeafExtKeyUsages); err != nil {
			return nil, fmt.Errorf("root %s: leaf %w", id, err)
		}

		for _, intBytes := range root.Intermediates {
			cert, err := cryptoutil.TryParseCertificate(intBytes)
			if err != nil {
				return bundles, err
			}

			bundle.Intermediates = append(bundle.Intermediates, cert)
		}

		bundles[id] = bundle
	}

	return bundles, nil
}

// LeafAlgorithmOptions is the dsse option for every bundle whose root
// declares leaf algorithms or leaf extended key usages. Every verifier that
// checks envelopes under a policy's roots passes it, or the declaration binds
// nowhere.
func LeafAlgorithmOptions(bundles map[string]TrustBundle) []dsse.VerificationOption {
	var opts []dsse.VerificationOption
	for _, b := range bundles {
		if len(b.LeafAlgorithms) > 0 {
			opts = append(opts, dsse.VerifyWithLeafAlgorithms(b.Root, b.LeafAlgorithms...))
		}
		if len(b.LeafExtKeyUsages) > 0 {
			opts = append(opts, dsse.VerifyWithLeafExtKeyUsages(b.Root, b.LeafExtKeyUsages...))
		}
	}
	return opts
}

type VerifyOption func(*verifyOptions)

type verifyOptions struct {
	verifiedSource source.VerifiedSourcer
	subjectDigests []string
	// chainedSeeds holds, per step, the seeds derived from consumers' verified
	// materials (chain_reach.go). Never part of subjectDigests: those are the
	// caller's, and only they may become VSA subjects.
	chainedSeeds        map[string][]string
	maxSubjectFanout    int
	aiServerURL         string
	aiProvider          AiProvider
	classScope          *ClassScope
	change              *ChangeContext
	clockSkewTolerance  time.Duration
	requireAllArtifacts bool
	// lazyStepSatisfaction enables within-step stop-at-first-pass on the
	// streamed arm. Default false — see WithLazyStepSatisfaction (lazy.go) for
	// the soundness argument and the three exclusions.
	lazyStepSatisfaction bool

	// materialManifests indexes detached material-manifest predicate bodies by
	// their sha256, supplied by the caller from the envelopes it ALREADY holds
	// (--attestations, --bundle, an Archivista subject walk). The engine never
	// fetches: a manifest is matched to its collection by the digest the signed
	// predicate names, not by filename or adjacency, so an unrelated manifest
	// sitting in the same bundle can never be substituted for the right one.
	materialManifests map[string][]byte
	inventoryLookup   func(string) ([]byte, bool)
	traceLookup       func(string) ([]byte, bool)

	// commitBinding, when non-empty, is the commit every step witness must be
	// bound to. Empty is the unbound zero value; see WithCommitBinding.
	commitBinding string

	// reachableFromMain answers a SubjectFrom candidate's commit; nil refuses
	// every SubjectFrom external (WithReachableFromMain).
	reachableFromMain MainReachability

	// servedMain answers a SubjectFrom external's servedMain; nil refuses
	// every one that declares it (WithServedMain).
	servedMain ServedMain

	// mergeBase answers an external that declares mergeBase; nil refuses
	// every one that does (WithMergeBase).
	mergeBase MergeBase

	// diffIdentity answers an external that declares diffIdentity; nil binds
	// such an external to the commit under evaluation only (WithDiffIdentity).
	diffIdentity DiffIdentity

	// gateMemo, set by verifySteps for an attestationsFrom policy, replays gate
	// verdicts across fixed-point rounds; stepGate is that memo scoped to the
	// step and context currently being gated (withStepGate). Both nil means
	// every gate is evaluated fresh.
	gateMemo *gateMemo
	stepGate *stepGate

	// cutoff decides functionary-matched signers under an algorithm policy
	// (WithAlgorithmCutoff); nil decides nothing.
	cutoff *algorithmCutoff
}

// withStepGate returns vo scoped to gating step under stepCtx. With no memo it
// returns vo itself.
func (vo *verifyOptions) withStepGate(step string, stepCtx map[string]interface{}) *verifyOptions {
	if vo.gateMemo == nil {
		return vo
	}
	scoped := *vo
	scoped.stepGate = vo.gateMemo.forStep(step, stepCtx)
	return &scoped
}

// WithInventoryLookup resolves modern companions through the caller's existing
// evidence source. Exact parent bindings are checked by the inventory hydrator.
func WithInventoryLookup(lookup func(string) ([]byte, bool)) VerifyOption {
	return func(vo *verifyOptions) { vo.inventoryLookup = lookup }
}

func inventoryLookup(vo *verifyOptions) func(string) ([]byte, bool) {
	return func(digest string) ([]byte, bool) {
		if body, ok := manifestLookup(vo)(digest); ok {
			return body, true
		}
		if vo != nil && vo.inventoryLookup != nil {
			return vo.inventoryLookup(digest)
		}
		return nil, false
	}
}

// WithMaterialManifests supplies legacy manifests and modern inventories by
// SHA-256. Legacy bodies use compact JSON; modern bodies use exact predicate bytes.
//
// Callers build this from whatever envelopes they loaded. Supplying nothing is
// valid and is the norm: a collection whose leaves are inline never consults it.
func WithMaterialManifests(manifests map[string][]byte) VerifyOption {
	return func(vo *verifyOptions) {
		vo.materialManifests = manifests
	}
}

// manifestLookup adapts the verify options into the lookup Collection.HydrateManifests
// expects. A nil vo or an empty index yields a lookup that finds nothing, which
// the hydrator reports as ErrManifestNotResolved — "the producer said it
// published this and we do not have it" — rather than as a silent pass.
func manifestLookup(vo *verifyOptions) func(string) ([]byte, bool) {
	return func(digest string) ([]byte, bool) {
		if vo == nil || len(vo.materialManifests) == 0 {
			return nil, false
		}
		body, ok := vo.materialManifests[digest]
		return body, ok
	}
}

// WithTraceLookup resolves a command-run/v0.3 skeleton's companion by the sha256
// the skeleton signs, for a companion that is not among the envelopes the caller
// already loaded (WithMaterialManifests is consulted first). The lookup grants
// no authority: the bytes are checked against the signed digest before use.
func WithTraceLookup(lookup func(string) ([]byte, bool)) VerifyOption {
	return func(vo *verifyOptions) { vo.traceLookup = lookup }
}

// traceCompanionLookup is the resolver a step gate hands to Collection.ResolveTraces.
func traceCompanionLookup(vo *verifyOptions) func(string) ([]byte, bool) {
	return func(digest string) ([]byte, bool) {
		if vo == nil {
			return nil, false
		}
		if body, ok := vo.materialManifests[digest]; ok {
			return body, true
		}
		if vo.traceLookup != nil {
			return vo.traceLookup(digest)
		}
		return nil, false
	}
}

func WithVerifiedSource(verifiedSource source.VerifiedSourcer) VerifyOption {
	return func(vo *verifyOptions) {
		vo.verifiedSource = verifiedSource
	}
}

func WithSubjectDigests(subjectDigests []string) VerifyOption {
	return func(vo *verifyOptions) {
		vo.subjectDigests = subjectDigests
	}
}

// WithSearchDepth is accepted for API compatibility and has no effect.
// Verification follows only what the seed digests match; relationship edges
// (BackRefs) are no longer followed, so there is no depth to bound. It stays
// exported because callers, including compat/go-witness/policy, still pass it.
func WithSearchDepth(_ int) VerifyOption {
	return func(*verifyOptions) {}
}

// WithMaxSubjectFanout enables the subject fan-out guard: during step
// verification, a closure digest matched by more than n candidates in one
// search is treated as a HUB (shared base-image layer, runner image,
// toolchain blob — digests that connect every build in a tenant), and
// candidates whose ONLY intersection with the search closure is a hub digest
// are rejected before the step gate. This confines a verify to the dispatch
// subject's own evidence closure (order ~10 attestations per commit) instead
// of the whole tenant corpus.
//
// SOUNDNESS: the guard only ever drops candidates, and admitted candidates
// still undergo per-envelope signature verification and the step gate, so
// its failure mode is a false REJECT, never a false PASS. n <= 0 disables
// the guard entirely (legacy behavior).
func WithMaxSubjectFanout(n int) VerifyOption {
	return func(vo *verifyOptions) {
		vo.maxSubjectFanout = n
	}
}

// WithAiProvider selects an operator-configured backend for this verification.
// The signed policy never supplies the backend credential.
func WithAiProvider(provider AiProvider) VerifyOption {
	return func(vo *verifyOptions) { vo.aiProvider = provider }
}

func WithAiServerURL(url string) VerifyOption {
	return func(vo *verifyOptions) {
		vo.aiServerURL = url
	}
}

// WithClockSkewTolerance sets the tolerance for policy expiry checks to
// accommodate clock differences between the policy author and verifier.
// A reasonable value is 30s-60s for CI/CD environments.
func WithClockSkewTolerance(d time.Duration) VerifyOption {
	return func(vo *verifyOptions) {
		vo.clockSkewTolerance = d
	}
}

// WithRequireAllArtifacts enables STRICT artifact matching for artifactsFrom
// edges (opt-in; default OFF). When enabled, the verifier fails closed if a
// producing step emits an artifact that the consuming step does NOT consume as
// a material — an unconsumed/extra artifact can indicate supply-chain injection
// (a file slipped into a step's output that nobody downstream checks).
//
// This is DEFAULT-OFF by design: existing policies routinely under-declare
// materials (build steps that read more than they enumerate), so enabling it
// unconditionally would break them. Off (the default) preserves the historical
// warn-only behavior — extra artifacts are logged, never rejected.
func WithRequireAllArtifacts() VerifyOption {
	return func(vo *verifyOptions) {
		vo.requireAllArtifacts = true
	}
}

func checkVerifyOpts(vo *verifyOptions) error {
	if vo.verifiedSource == nil {
		return ErrInvalidOption{
			Option: "verified source",
			Reason: "a verified attestation source is required",
		}
	}

	if len(vo.subjectDigests) == 0 {
		return ErrInvalidOption{
			Option: "subject digests",
			Reason: "at least one subject digest is required",
		}
	}

	// A negative clock-skew tolerance SHRINKS the validity window (premature
	// expiry / unidirectional skew), which is a fail-open soundness hole: it
	// could reject a policy that has not actually expired, or — if abused —
	// move the effective expiry. Tolerance must only ever widen the window.
	if vo.clockSkewTolerance < 0 {
		return ErrInvalidOption{
			Option: "clock skew tolerance",
			Reason: "clock skew tolerance must be non-negative",
		}
	}

	if vo.commitBinding != "" {
		commit, err := normalizeCommitBinding(vo.commitBinding)
		if err != nil {
			return ErrInvalidOption{Option: "commit binding", Reason: err.Error()}
		}
		vo.commitBinding = commit
	}

	return nil
}

// Validate checks the policy for structural errors, including:
//   - Self-referencing steps (AttestationsFrom contains the step itself)
//   - References to non-existent steps
//   - Circular dependencies in AttestationsFrom chains
//   - Step.ExternalFrom entries referencing undefined external attestations
//
// validateStepShape checks one step's references and the policies it declares:
// self-references and unknown steps in attestationsFrom, unknown names in
// externalFrom, a malformed timestamp constraint, and every attestation's own
// validation (which covers its AI policies).
//
// Split out of Policy.Validate so that function stays under the funlen ceiling;
// the cycle detection that needs the whole step graph stays there.
func (p Policy) validateStepShape(name string, step Step) error {
	for _, dep := range step.AttestationsFrom {
		if dep == name {
			return ErrSelfReference{Step: name}
		}
		if _, ok := p.Steps[dep]; !ok {
			return fmt.Errorf("step %q references unknown step %q in attestationsFrom", name, dep)
		}
	}

	// Flat existence check for external-attestation references. External
	// attestations cannot reference each other (Collection-graph semantics
	// do not apply to them), so no cycle/DFS logic is needed here.
	for _, extName := range step.ExternalFrom {
		if _, ok := p.ExternalAttestations[extName]; !ok {
			return ErrUnknownExternalAttestation{Step: name, Name: extName}
		}
	}

	// Reject malformed timestamp constraints at load time so an unparseable
	// maxAge or inverted window fails policy validation instead of rejecting
	// every collection at verify time.
	if err := step.TimestampConstraint.Validate(); err != nil {
		return fmt.Errorf("step %q: %w", name, err)
	}
	warnMaxAgePublicKey(name, step)
	warnURIGlobMissingRef(fmt.Sprintf("step %q", name), step.Functionaries)

	if err := validateNodeObservedStep(name, step); err != nil {
		return err
	}

	if err := validateThreshold(step); err != nil {
		return fmt.Errorf("step %q: %w", name, err)
	}

	// Reject malformed AllowedUntracked globs at load time (#9815) so a typo
	// cannot silently match nothing (strict) or be discovered only at verify.
	if _, err := compileAllowedUntracked(step.AllowedUntracked); err != nil {
		return fmt.Errorf("step %q: %w", name, err)
	}

	if err := validateRequiredArtifacts(step); err != nil {
		return fmt.Errorf("step %q: %w", name, err)
	}

	for _, att := range step.Attestations {
		if err := att.Validate(); err != nil {
			return fmt.Errorf("step %q: %w", name, err)
		}
	}
	return nil
}

// validateExternalAiPolicies validates the AI policies on every external
// attestation. External attestations carry AI policies exactly as steps do, so
// an unasserted or duplicate-named question must be refused on both paths.
func (p Policy) validateExternalAiPolicies() error {
	for _, name := range sortedNames(p.ExternalAttestations) {
		external := p.ExternalAttestations[name]
		if err := validateAiPolicySet(external.AiPolicies, fmt.Sprintf("external attestation %q", name)); err != nil {
			return err
		}
		if err := external.ValidateCommitSubject(); err != nil {
			return fmt.Errorf("external attestation %q: %w", name, err)
		}
		if err := external.ValidateNested(); err != nil {
			return fmt.Errorf("external attestation %q: %w", name, err)
		}
	}
	return nil
}

// ValidateCommitSubject refuses a malformed commitSubject, and any
// commitSubject on an external whose predicate type is an attestation
// collection: collections keep only the hardened-git SHA-1 arm. An empty
// commitSubject is valid. Policy.Validate runs it for every external;
// cilock policy validate runs it too.
func (e ExternalAttestation) ValidateCommitSubject() error {
	if e.CommitSubject == "" {
		return nil
	}
	if err := cryptoutil.ValidateCommitSubjectPrefix(e.CommitSubject); err != nil {
		return err
	}
	if attestation.IsCollectionType(e.PredicateType) {
		return fmt.Errorf("commitSubject does not apply to predicateType %s: an attestation collection binds its commit through a hardened git attestation", e.PredicateType)
	}
	return nil
}

func (p Policy) Validate() error { //nolint:gocognit,gocyclo,funlen // one linear list of structural refusals, each a few lines; splitting it scatters the order they run in
	// A human-request module belongs in the humanRequest section; anywhere a
	// rule is evaluated it refuses the policy (humanrequest_section.go).
	if err := p.refuseHumanRequestModulesAnywhere(); err != nil {
		return err
	}
	// Check self-references and unknown steps.
	for name, step := range p.Steps {
		// R3_185/187/209 (#6266): the map key is the authoritative step name at
		// verify time, but Step.Name is what artifact/cross-step wiring and error
		// messages use. When they disagree — or Name is empty — verification fails
		// later with a misleading error that does not name the real cause.
		if step.Name == "" || step.Name != name {
			if Hardening().EnforceStepNameCoherence {
				// Enforce (opt-in): reject the misconfiguration at load time with a
				// clear error instead of a misleading verify-time failure.
				return ErrStepNameIncoherent{Key: name, Name: step.Name}
			}
			// Warn-first (default): no error is returned, so behavior is unchanged.
			if step.Name == "" {
				log.Warnf("policy misconfiguration: step keyed %q has an empty Name; verification will fail at runtime with a misleading error (#6266)", name)
			} else {
				log.Warnf("policy misconfiguration: step keyed %q has mismatched Name %q; verification will fail at runtime with a misleading error (#6266)", name, step.Name)
			}
		}

		if err := p.validateStepShape(name, step); err != nil {
			return err
		}
	}
	if err := p.validateExternalAiPolicies(); err != nil {
		return err
	}
	if err := p.validateSubjectFrom(); err != nil {
		return err
	}
	if err := p.validateSignersFrom(); err != nil {
		return err
	}
	if err := errors.Join(p.validateRelated(), p.validatePeers()); err != nil {
		return err
	}
	for _, name := range sortedNames(p.ExternalAttestations) {
		warnURIGlobMissingRef(fmt.Sprintf("external attestation %q", name), p.ExternalAttestations[name].Functionaries)
	}

	// DFS cycle detection.
	const (
		white = 0 // unvisited
		gray  = 1 // in current path
		black = 2 // finished
	)
	color := make(map[string]int)
	var path []string

	// The graph is attestationsFrom ∪ artifactsFrom (#9813). Each relation alone
	// may be acyclic while their union is not: `a artifactsFrom b` plus
	// `b attestationsFrom a` lets a's artifact pruning depend on b's Rego verdict
	// and b's Rego input depend on a's pruning. The attestationsFrom fixed point
	// in verifySteps has a round bound only on an acyclic union, so such a
	// policy is refused here instead of failing to converge at verify time.
	// kinds[i] is the relation of the edge path[i] -> path[i+1].
	var kinds []string
	var dfs func(name string) error
	dfs = func(name string) error {
		color[name] = gray
		path = append(path, name)

		for _, e := range stepDependencyEdges(p.Steps[name]) {
			switch color[e.to] {
			case gray:
				start := slices.Index(path, e.to)
				cycle := append(append([]string(nil), path[start:]...), e.to)
				err := ErrCircularDependency{Steps: cycle}
				edges := append(append([]string(nil), kinds[start:]...), e.kind)
				// A cycle through attestationsFrom alone keeps the message it has
				// always had; one through artifactsFrom names each relation.
				if slices.Contains(edges, relArtifactsFrom) {
					err.Edges = edges
				}
				return err
			case white:
				kinds = append(kinds, e.kind)
				if err := dfs(e.to); err != nil {
					return err
				}
				kinds = kinds[:len(kinds)-1]
			}
		}

		color[name] = black
		path = path[:len(path)-1]
		return nil
	}

	// Name order, so the cycle reported for a policy is the same on every run.
	for _, name := range p.sortedStepNames() {
		if color[name] == white {
			if err := dfs(name); err != nil {
				return err
			}
		}
	}

	return nil
}

const (
	relAttestationsFrom = "attestationsFrom"
	relArtifactsFrom    = "artifactsFrom"
)

type stepDependencyEdge struct {
	to, kind string
}

// stepDependencyEdges lists step's outgoing dependency edges over both
// relations, attestationsFrom first, in declaration order.
func stepDependencyEdges(step Step) []stepDependencyEdge {
	edges := make([]stepDependencyEdge, 0, len(step.AttestationsFrom)+len(step.ArtifactsFrom))
	for _, dep := range step.AttestationsFrom {
		edges = append(edges, stepDependencyEdge{to: dep, kind: relAttestationsFrom})
	}
	for _, dep := range step.ArtifactsFrom {
		edges = append(edges, stepDependencyEdge{to: dep, kind: relArtifactsFrom})
	}
	return edges
}

// topologicalSort returns the step names in an order that respects AttestationsFrom
// dependencies (i.e., if step A depends on step B, B comes before A). Uses Kahn's
// algorithm. Returns an error if the graph has a cycle (should be caught by Validate first).
func (p Policy) topologicalSort() ([]string, error) {
	// Build adjacency list and in-degree count.
	inDegree := make(map[string]int)
	dependents := make(map[string][]string) // dep -> steps that depend on it
	for name := range p.Steps {
		inDegree[name] = 0
	}
	for name, step := range p.Steps {
		for _, dep := range step.AttestationsFrom {
			dependents[dep] = append(dependents[dep], name)
			inDegree[name]++
		}
	}

	// Seed the queue with steps that have no dependencies.
	//
	// DETERMINISM (#7958): Go randomizes map iteration, so seeding straight
	// from inDegree gives a different step order on every run. Step order
	// decides the order in which BackRefs widen the search set, which decides
	// the order candidates are returned in, which — under the minimum-witness
	// stop — decides WHICH collection becomes the witness and gets signed.
	// AttestationsFrom only constrains dependencies; among independent steps
	// the tie-break has to come from somewhere, and a name sort is the only
	// one available that is a function of the policy rather than of the run.
	queue := make([]string, 0)
	for name, deg := range inDegree {
		if deg == 0 {
			queue = append(queue, name)
		}
	}
	sort.Strings(queue)

	var sorted []string
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		sorted = append(sorted, curr)

		// dependents[curr] was built by ranging p.Steps, so it too carries a
		// random order; sort the newly-ready set before enqueueing it.
		ready := make([]string, 0, len(dependents[curr]))
		for _, dep := range dependents[curr] {
			inDegree[dep]--
			if inDegree[dep] == 0 {
				ready = append(ready, dep)
			}
		}
		sort.Strings(ready)
		queue = append(queue, ready...)
	}

	if len(sorted) != len(p.Steps) {
		return nil, fmt.Errorf("cycle detected during topological sort")
	}

	return sorted, nil
}

// VerifyWithExternals is the richer entry point that returns external
// attestation results alongside step results. Policy.Verify is preserved for
// backward compatibility and internally delegates to VerifyWithExternals.
func (p Policy) VerifyWithExternals(ctx context.Context, opts ...VerifyOption) (bool, map[string]StepResult, map[string]ExternalResult, error) {
	if err := ctx.Err(); err != nil {
		return false, nil, nil, err
	}
	vo := &verifyOptions{}

	for _, opt := range opts {
		opt(vo)
	}
	pass, stepResults, externalResults, err := p.verifyWithExternals(ctx, vo)
	// A signer past its cutoff whose records could not be read ends the
	// verify with no verdict wherever it was met: a step, an external that
	// failed or was required, or a related or subjectFrom statement
	// (#25757, #25825). Only another no-verdict outcome is kept, so a
	// denial or a pass never stands on a record that was not read.
	if unread := vo.cutoff.unreadRefusal(); unread != nil && !NoVerdict(err) {
		return false, stepResults, externalResults, unread
	}
	return pass, stepResults, externalResults, err
}

func (p Policy) verifyWithExternals(ctx context.Context, vo *verifyOptions) (bool, map[string]StepResult, map[string]ExternalResult, error) { //nolint:gocognit,gocyclo,funlen // canonical top-level verification entry point; linear flow (opts → validate → externals → steps → aggregate) benefits from locality
	if err := checkVerifyOpts(vo); err != nil {
		return false, nil, nil, err
	}

	if time.Now().After(p.Expires.Add(vo.clockSkewTolerance)) {
		return false, nil, nil, ErrPolicyExpired(p.Expires.Time)
	}

	// Validate the policy structure (self-references, unknown steps, cycles).
	if err := p.Validate(); err != nil {
		return false, nil, nil, err
	}

	// Step.About is honoured only on a policy DecodePolicyEnvelope decoded
	// from a v0.2 envelope, and only with the value it knows. Refused here,
	// before any evidence is searched.
	if err := p.checkStepAbout(); err != nil {
		return false, nil, nil, err
	}

	// Pusher conditions (pusher_scope.go): refuse what this engine cannot
	// honour. Before the class check, so a pusher-only appliesTo outside v0.5
	// is named for what it is.
	if err := p.checkPusherConditions(); err != nil {
		return false, nil, nil, err
	}
	// Step.AppliesTo: refuse what this engine cannot honour, then drop the
	// steps the class scope does not require. Before any evidence is read.
	if err := p.checkStepAppliesTo(); err != nil {
		return false, nil, nil, err
	}
	// Waiver and Additions: refuse what this engine cannot honour.
	if err := p.checkWaiversAndAdditions(); err != nil {
		return false, nil, nil, err
	}
	trustBundles, err := p.TrustBundles()
	if err != nil {
		return false, nil, nil, err
	}
	// Policy additions and exceptions (policy_inputs_verify.go): verified
	// additions on the change's commits widen the class scope before it
	// selects steps; exceptions for the selected steps are applied to the
	// step results below.
	match := verifierMatcher(trustBundles)
	if err := p.scopeWithAdditions(ctx, vo, match); err != nil {
		return false, nil, nil, err
	}
	// The steps and externals the push signer does not take go first: the
	// pusher must be known for a policy that declares any condition, whether
	// or not the class scope would also remove the conditional item.
	p, err = p.pusherScoped(vo)
	if err != nil {
		return false, nil, nil, err
	}
	p, err = p.scoped(vo)
	if err != nil {
		return false, nil, nil, err
	}
	exceptions, err := p.readExceptionsFor(ctx, vo)
	if err != nil {
		return false, nil, nil, err
	}

	// Verify external attestations BEFORE step verification so their results
	// are available when building Rego input.external for steps that
	// reference them via Step.ExternalFrom.
	//
	// Subject-graph isolation: we pass vo.subjectDigests as-is and do NOT
	// feed the externals' additional subjects back into the policy's
	// running seed set. This keeps Collection-graph semantics independent
	// from external-verification semantics (see issue #39 non-goals).
	externalResults, err := p.verifyExternalAttestations(ctx, vo, trustBundles, nil)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, nil, externalResults, ctxErr
	}
	if err != nil {
		return false, nil, externalResults, err
	}

	// Once per assignment of the externals the steps read, when a choice of
	// candidate exists; otherwise once, as before (external_assignments.go).
	stepResults, err := p.verifyStepsOverExternals(ctx, vo, trustBundles, externalResults)
	// Candidate rejection records are not a completed verdict when the
	// caller's evaluation budget expired while a provider was answering.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, stepResults, externalResults, ctxErr
	}
	if err != nil {
		return false, stepResults, externalResults, err
	}
	// Externals keyed by evidence hold each passed collection of their step
	// (external_subject_from.go). Validate refused any step that reads such a
	// step, so no verdict above was judged on a collection this drops.
	if err := p.applySubjectFrom(ctx, vo, trustBundles, stepResults, externalResults); err != nil {
		return false, stepResults, externalResults, err
	}
	// Externals that read the steps' signers are decided now, over the steps
	// as they stand after subjectFrom (external_signers_from.go).
	if p.hasLateExternal() {
		late, err := p.verifyExternalAttestations(ctx, vo, trustBundles, stepResults)
		for name, er := range late {
			externalResults[name] = er
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return false, stepResults, externalResults, ctxErr
		}
		if err != nil {
			return false, stepResults, externalResults, err
		}
	}
	if err := refusedAIResults(stepResults, externalResults); err != nil {
		return false, stepResults, externalResults, err
	}
	p.applyWaivers(ctx, vo, stepResults, exceptions, match)

	// A policy must affirmatively verify something to pass. A step imposes a real
	// obligation; an external attestation only counts if it was actually
	// satisfied — a Skipped (optional, unmatched) external verifies nothing.
	// A policy with no steps whose only external is Skipped therefore proves
	// nothing and must fail closed rather than pass vacuously
	// (GHSA-rgp5-33mp-jhfm). The no-steps-and-no-externals case is already
	// rejected with an error in verifySteps.
	pass := true
	// An optional step is no obligation, so it verifies nothing by itself.
	verifiedSomething := false
	for _, step := range p.Steps {
		if !step.Optional {
			verifiedSomething = true
		}
	}
	for name, result := range stepResults {
		// An optional step is evidence an external reads, never a
		// requirement (external_attestations_from.go).
		if p.Steps[name].Optional {
			continue
		}
		// A step a valid policy-exception waived counts as satisfied.
		if !result.Analyze() && result.Waived == nil {
			pass = false
		}
	}
	for _, er := range externalResults {
		if !er.Analyze() {
			pass = false
		}
		if !er.Skipped {
			verifiedSomething = true
		}
	}
	if !verifiedSomething {
		pass = false
	}

	return pass, stepResults, externalResults, nil
}

// An alternate passing witness may satisfy an existential step. Without one,
// an unanswered required question, or a Rego evaluation that ran out of time
// (#9820), is a refusal, not a signed negative finding.
// Steps and externals are walked in name order so the refusal reported is the
// same on every run.
func refusedAIResults(steps map[string]StepResult, externals map[string]ExternalResult) error {
	for _, name := range sortedNames(steps) {
		result := steps[name]
		if result.HasPassed() {
			continue
		}
		for _, rejected := range result.Rejected {
			if refusal := evaluationRefusal(rejected.Reason); refusal != nil {
				return refusal
			}
		}
	}
	for _, name := range sortedNames(externals) {
		result := externals[name]
		if result.Skipped || len(result.Passed) > 0 {
			continue
		}
		for _, rejected := range result.Rejected {
			if refusal := evaluationRefusal(rejected.Reason); refusal != nil {
				return refusal
			}
		}
	}
	return nil
}

// Verify is the backward-compatible entry point; it discards the external
// result map. Callers that need external attestation details should use
// VerifyWithExternals.
func (p Policy) Verify(ctx context.Context, opts ...VerifyOption) (bool, map[string]StepResult, error) {
	pass, stepResults, _, err := p.VerifyWithExternals(ctx, opts...)
	return pass, stepResults, err
}

// verifySteps runs step verification to a JOINT fixed point with artifact
// pruning (#9813).
//
// One round (verifyStepsRound) verifies every step and then prunes collections
// whose artifactsFrom chain fails. An attestationsFrom dependent's Rego input,
// though, is built DURING the step loop, before pruning, so a dependency
// collection the chain check later rejects would already have been judged by
// the dependent's Rego. A policy could flip FAIL→PASS on evidence about a
// different artifact.
//
// So the round is repeated with each dependent's Rego context taken from the
// dependency's CONVERGED Passed set, until the context every dependent was
// judged on equals what survived pruning. Every dependent collection, passed
// or rejected, is re-gated, because an arbitrary Rego rule need not be
// monotone in its input. Re-gating goes through gateMemo: a collection whose
// step and input context are unchanged replays its earlier verdict instead of
// re-running Rego and AI, so the outcome cannot depend on how many rounds ran.
//
// Each later round takes its context from the previous round's survivors, so
// a dependency set can SHRINK (a pruned collection leaves) or GROW back (a
// dependent Rego rule that rejected everything under a larger context passes
// under the pruned one, and its evidence then satisfies an artifactsFrom edge
// further down). Neither direction is ruled out, so there is no monotone
// measure; the loop is bounded instead.
//
// Bound: a round settles at least one more attestationsFrom edge along every
// dependency path, so on a policy whose combined attestationsFrom and
// artifactsFrom graph is acyclic every context is final after at most
// len(p.Steps) rounds, plus one to observe it (checked against the Lean policy
// model, and tight: a chain of n attestationsFrom steps needs n+1). Validate
// refuses a cycle in that union, because the bound is false there: an
// artifactsFrom edge feeding back into a Rego context can oscillate or need
// more rounds than any step-count bound. ErrAttestationsFromNotConverged stays
// as the defensive fail-closed exit should the loop ever run out of rounds;
// it never returns a verdict judged on evidence the verify rejected. The bound
// also caps what an adversarial corpus can cost: at most len(p.Steps)+1 rounds.
//
// Policies without attestationsFrom, and those whose dependencies lose
// nothing to pruning, converge after the first round, unchanged from before.
// Only a policy with attestationsFrom can need a second round, so only that
// shape pays for the memo.
func (p Policy) verifySteps(ctx context.Context, vo *verifyOptions, trustBundles map[string]TrustBundle, externalResults map[string]ExternalResult) (map[string]StepResult, error) {
	if !p.searchExpansionIsMonotone() {
		memoized := *vo
		memoized.gateMemo = newGateMemo()
		vo = &memoized
	}
	// Chained reach (chain_reach.go): each hop re-runs verification with the
	// seeds the previous hops derived from verified consumer materials. A
	// verify that derives nothing runs exactly one hop.
	return runChainHops(maxChainHops, func(chained map[string][]string) (map[string]StepResult, map[string][]string, error) {
		hopVO := *vo
		hopVO.chainedSeeds = chained
		// Chained seeds only grow, so none means the first hop: the one
		// pass that runs over the source as handed in.
		return p.verifyStepsFixedPoint(ctx, &hopVO, trustBundles, externalResults, len(chained) == 0)
	})
}

// verifyStepsFixedPoint runs verifyStepsRound to the attestationsFrom fixed
// point and returns the converged results with the chained seeds the last
// round derived. firstHop says this verify has not searched the source yet,
// so the first round may use it as handed in.
func (p Policy) verifyStepsFixedPoint(ctx context.Context, vo *verifyOptions, trustBundles map[string]TrustBundle, externalResults map[string]ExternalResult, firstHop bool) (map[string]StepResult, map[string][]string, error) {
	var override map[string][]PassedCollection // nil: the first round reads the live results
	history := rejectionHistory{}              // earlier rounds' reasons, for the converged round's rejections (#13583)
	maxRounds := len(p.Steps) + 1
	for round := 1; ; round++ {
		// Every round starts from empty results, so it must read what a fresh
		// verify would (withFreshSource): over a seen-tracking source a repeat
		// round or hop got nothing back for a step it had already searched (#13116).
		roundVO := vo
		if round > 1 || !firstHop {
			roundVO = vo.withFreshSource()
		}
		results, used, derived, err := p.verifyStepsRound(ctx, roundVO, trustBundles, externalResults, override)
		if err != nil {
			return nil, nil, err
		}
		next, converged := convergedRegoContext(used, results)
		if converged {
			history.annotate(results)
			return results, derived, nil
		}
		if round >= maxRounds {
			return nil, nil, ErrAttestationsFromNotConverged{Rounds: round}
		}
		history.record(results)
		override = next
	}
}

// convergedRegoContext compares the dependency sets a round fed into Rego
// (used) with what those dependencies hold after that round's artifact pruning
// (results). converged is true when every set matches by content key, so every
// dependent was judged on exactly the evidence that survived. next is the
// surviving set per dependency: the context for the following round.
func convergedRegoContext(used map[string][]PassedCollection, results map[string]StepResult) (next map[string][]PassedCollection, converged bool) {
	converged = true
	next = make(map[string][]PassedCollection, len(used))
	for dep, ctxSet := range used {
		survivors := results[dep].Passed
		next[dep] = survivors
		if !samePassedCollections(ctxSet, survivors) {
			converged = false
		}
	}
	return next, converged
}

// samePassedCollections reports whether a and b hold the same collections by
// content key, ignoring order.
func samePassedCollections(a, b []PassedCollection) bool {
	if len(a) != len(b) {
		return false
	}
	keys := make(map[string]int, len(a))
	for _, pc := range a {
		keys[passedCollectionKeyOf(pc)]++
	}
	for _, pc := range b {
		k := passedCollectionKeyOf(pc)
		if keys[k] == 0 {
			return false
		}
		keys[k]--
	}
	return true
}

// regoContextResults returns the view of resultsByStep that step's Rego
// context is built from, and records into used the dependency sets it hands
// out. With override nil the view is the live results (the first round); otherwise
// each attestationsFrom dependency's Passed set is replaced by override's,
// which holds the previous round's converged evidence.
//
// buildStepRegoContext reads only the step's attestationsFrom entries, so the
// view carries only those.
func regoContextResults(step Step, resultsByStep map[string]StepResult, override, used map[string][]PassedCollection) map[string]StepResult {
	if len(step.AttestationsFrom) == 0 {
		return resultsByStep
	}
	view := make(map[string]StepResult, len(step.AttestationsFrom))
	for _, dep := range step.AttestationsFrom {
		result, ok := resultsByStep[dep]
		if ov, has := override[dep]; has {
			result.Passed = ov
			ok = true
		}
		if ok {
			view[dep] = result
		}
		// First observation wins. A dependency is verified before all of its
		// dependents and not touched again within a pass, and the only thing
		// that replays a pass (the lazy demand valve) is disabled for any
		// policy with attestationsFrom (lazyWitnessEligible).
		if _, seen := used[dep]; !seen {
			used[dep] = result.Passed
		}
	}
	return view
}

// verifyStepsRound runs ONE round of the step-verification loop plus artifact
// pruning, and returns the attestationsFrom dependency sets it fed to Rego.
// Extracted from the old Policy.Verify body to make room for
// external-attestation verification ordering without ballooning the single
// function.
// VERBATIM frozen copy of the pre-lazy engine, which exists precisely so a
// mutation here cannot move the oracle with it. dupl is exempted for _test.go
// but reports the pair anchored on this side. Any OTHER duplicate of this body
// would be a real finding — check the reported partner before re-suppressing.
//
//nolint:dupl // the only clone of this body is lazy_frozen_oracle_test.go's
func (p Policy) verifyStepsRound(ctx context.Context, vo *verifyOptions, trustBundles map[string]TrustBundle, externalResults map[string]ExternalResult, override map[string][]PassedCollection) (map[string]StepResult, map[string][]PassedCollection, map[string][]string, error) { //nolint:gocognit,gocyclo,funlen // loop body mixes search / functionary / context-build / demand-valve replay on shared per-pass state; splitting would require threading state through extra parameters
	// Validate that all artifactsFrom references point to steps defined in the policy.
	// This catches configuration errors early rather than producing confusing
	// "failed to verify artifacts" errors during the artifact comparison phase.
	for stepName, step := range p.Steps {
		for _, ref := range step.ArtifactsFrom {
			if _, ok := p.Steps[ref]; !ok {
				return nil, nil, nil, fmt.Errorf("step %q references unknown step %q in artifactsFrom", stepName, ref)
			}
		}
	}

	attestationsByStep := make(map[string][]string)
	for name, step := range p.Steps {
		for _, attestation := range step.Attestations {
			attestationsByStep[name] = append(attestationsByStep[name], attestation.Type)
		}
	}

	// Compute topological order so that steps are verified after their
	// AttestationsFrom dependencies, enabling cross-step context.
	stepOrder, err := p.topologicalSort()
	if err != nil {
		return nil, nil, nil, err
	}

	resultsByStep := make(map[string]StepResult)
	used := make(map[string][]PassedCollection)

	// SEED-ONLY REACH. Verification searches exactly the caller's seed
	// digests. A collection's relationship edges (its BackRefs: commithash,
	// parenthash, pipeline URL, tree roots) are never turned into new search
	// seeds: evidence a policy step relies on must be matched by a seed the
	// caller supplied. There is no search depth; WithSearchDepth is accepted
	// and ignored.
	//
	// Minimum-witness Phase 1 (default OFF). lazyWitnessEligible is the
	// policy-shape gate; the valve tracks steps whose truncated stream has been
	// DEMANDED back. A valve firing REPLAYS the pass over the same seeds, so the
	// repair pass re-searches exactly what the truncated pass under-used and
	// reaches no further. Firings are bounded by the step count (each marks at
	// least one new step and marks are never cleared), so the loop runs at most
	// 1 + len(p.Steps) times.
	lazyEligible := p.lazyWitnessEligible(vo)
	valve := newDemandValve()

	for {
		// Steps whose candidate stream stopped at their first passing
		// collection during THIS pass — the valve's input.
		var truncatedSteps []string

		for _, stepName := range stepOrder {
			step := p.Steps[stepName]

			// Build cross-step context from already-verified dependencies
			// AND external-attestation context (input.external.<name>) from
			// this step's ExternalFrom list. When either AttestationsFrom or
			// ExternalFrom is non-empty, Rego input is wrapped; otherwise
			// input is the raw attestor JSON (backward compat). Built BEFORE
			// the search: its inputs (resultsByStep + externalResults) cannot
			// change while this step's candidates are fetched.
			// Only the part of input.steps the step's rego can read is decoded and
			// held (rego_steps_need.go); anything the analysis does not understand
			// builds all of it.
			var need *stepsNeed
			if len(step.AttestationsFrom) > 0 {
				need = stepRegoNeed(step)
			}
			stepCtx, ambiguous := buildStepRegoContextNeeded(step, regoContextResults(step, resultsByStep, override, used), externalResults, need)
			if ambiguous != nil {
				// Refuse rather than evaluate a context that hides a body
				// (#11397): failing closed here is the only safe answer.
				return nil, nil, nil, ambiguous
			}
			// Convert input.steps to OPA terms once for this step instead of once
			// per attestor evaluation (#19083).
			if !lazyInputEnabled.Load() {
				stepCtx = withPreparedSteps(stepCtx)
			}
			// Gate verdicts replay across fixed-point rounds while this step's
			// context is unchanged (gateMemo); vo itself when no memo is set.
			gateVO := vo.withChainedSeeds(step.Name).withStepGate(step.Name, stepCtx)

			var stepResult StepResult
			//nolint:nestif // the streamed-vs-batch dispatch is two parallel arms by design; hoisting either arm would separate it from the fallback it must stay verdict-identical to
			if streamer, ok := vo.verifiedSource.(source.StreamingVerifiedSourcer); ok {
				// INTERLEAVED path (#7572): consume candidates one at a time —
				// verify, triage, gate, compact — so at most one decoded
				// envelope body is in flight per turn, instead of
				// materializing the full matching set before evaluation.
				streamed, candidates, truncated, serr := p.verifyStepStreamed(ctx, streamer, step, gateVO, trustBundles, stepCtx, attestationsByStep[stepName], lazyEligible && valve.lazyAllowedFor(stepName))
				if serr != nil {
					return nil, nil, nil, serr
				}
				stepResult = streamed
				if truncated {
					truncatedSteps = append(truncatedSteps, stepName)
				}
				if candidates == 0 {
					// Same empty-result diagnosis as the batch path below,
					// under the same once-per-verify depth guard (#7572) —
					// see diagnoseEmptyResultOnce. A nil diag means "already
					// adjudicated at an earlier depth"; nothing is appended
					// and nothing else in this iteration has work to do,
					// since a zero-candidate stream leaves stepResult with no
					// Passed and no Rejected entries to merge or expand from.
					if diag := diagnoseEmptyResultOnce(ctx, vo.verifiedSource, stepName, resultsByStep[stepName], gateVO.subjectDigests, attestationsByStep[stepName]); diag != nil {
						placeholder := source.CollectionVerificationResult{Errors: []error{diag}}
						if _, rejected := step.triageOne(ctx, vo.cutoff, placeholder, trustBundles); rejected != nil {
							stepResult.Rejected = append(stepResult.Rejected, *rejected)
						}
					}
				}
			} else {
				// Use search to get all the attestations that match the supplied step name and subjects
				collections, err := vo.verifiedSource.Search(ctx, stepName, gateVO.subjectDigests, attestationsByStep[stepName])
				if err != nil {
					return nil, nil, nil, fmt.Errorf("%w: searching step %q: %w", ErrEvidenceUnavailable, stepName, err)
				}

				if len(collections) == 0 {
					// Distinguish "no envelope loaded for this step" from
					// "envelope IS loaded but operator's artifact digest
					// isn't a subject of it." Without this the operator
					// chases a phantom 'did I load my attestation?' issue
					// when the real problem is digest mismatch / scoping.
					// (Fixes blind Linux UX test Bug 2.)
					//
					// A nil diag means the step was already adjudicated at an
					// earlier depth, so this empty result carries no new
					// information — see diagnoseEmptyResultOnce (#7572).
					// Nothing below can act on an empty collection set, so
					// skip the rest of the iteration.
					diag := diagnoseEmptyResultOnce(ctx, vo.verifiedSource, stepName, resultsByStep[stepName], gateVO.subjectDigests, attestationsByStep[stepName])
					if diag == nil {
						continue
					}
					collections = append(collections, source.CollectionVerificationResult{Errors: []error{diag}})
				}

				// Verify the functionaries
				cutoff := vo.cutoff.scoped()
				functionaryCheckResults := step.checkFunctionaries(ctx, cutoff, collections, trustBundles)
				// An unread countersign record counts only on a collection
				// this search's fan-out guard and gate would keep (#25863).
				if cutoff.holding() {
					guard, digests := guardOver(functionaryCheckResults.Passed, gateVO.subjectDigests, vo.maxSubjectFanout, vo.commitBinding, stepRequiredTypes(step))
					cutoff.settle(step, guard, digests, vo.commitBinding, true)
				}

				// Subject fan-out guard: confine this verify to the dispatch
				// subject's evidence closure — candidates connected only through
				// hub digests are dropped before the gate's attestation checks.
				// Applied to the FUNCTIONARY-AUTHORIZED set, never the raw
				// candidates: only evidence the policy authorizes for THIS step
				// may classify a digest as a hub, or a signer trusted for some
				// other step could flood a victim digest and suppress this step's
				// legitimate evidence. False-reject-only; see filterHubOnlyPassed.
				var hubRejected []RejectedCollection
				if vo.maxSubjectFanout > 0 {
					functionaryCheckResults.Passed, hubRejected = filterHubOnlyPassed(functionaryCheckResults.Passed, gateVO.subjectDigests, vo.maxSubjectFanout, vo.commitBinding, stepRequiredTypes(step))
				}

				passedCollections := make([]source.CollectionVerificationResult, len(functionaryCheckResults.Passed))
				for i, pc := range functionaryCheckResults.Passed {
					passedCollections[i] = pc.Collection
				}

				stepResult = step.validateAttestationsBound(ctx, passedCollections, gateVO, stepCtx)
				stepResult.Rejected = append(stepResult.Rejected, functionaryCheckResults.Rejected...)
				// Hub-suppressed candidates are reported, never silently dropped:
				// an operator whose expected evidence was demoted as a hub sees
				// the exact digests and the limit that fired.
				stepResult.Rejected = append(stepResult.Rejected, hubRejected...)
			}

			// We perform many searches against the same step (once per depth
			// iteration), so we merge results across depths. The SAME collection
			// can be returned on multiple iterations once its subjects re-enter
			// the search set, so we de-duplicate Passed collections by content
			// key (#5746, finding F12): accumulating duplicates inflates trust
			// signals and the step_results UI with phantom passing collections.
			if result, ok := resultsByStep[stepName]; ok && result.Step != "" {
				result.Passed = mergePassedCollections(result.Passed, stepResult.Passed)
				// Rejected entries get the same cross-depth de-duplication as
				// Passed (#7572): a source without seen-envelope exclusion
				// (judge-api's EntSource) re-returns the same envelope every
				// depth, and each RejectedCollection retains the FULL parsed
				// envelope — payload bytes, statement subject tree, collection
				// attestor tree. Appending raw retained one multi-MB parse
				// tree per depth per rejection. Identity is content-based
				// (statement + reason), so distinct rejections — including the
				// same collection rejected for a different reason at a later
				// depth — are all preserved. Rejected entries never affect the
				// verdict (see searchExpansionIsMonotone).
				result.Rejected = mergeRejectedCollections(result.Rejected, stepResult.Rejected)
				resultsByStep[stepName] = result
			} else {
				resultsByStep[stepName] = stepResult
			}
		}

		// DEMAND VALVE (minimum-witness Phase 1, lazy only; no-op when the
		// option is off because truncatedSteps is then always empty).
		//
		// A step that stopped at its first passing collection produced a
		// WITNESS, not a survey. If the verify is globally satisfied on that
		// witness, the skipped candidates cannot change the verdict (every
		// verdict component is existential over Passed) and we fall through to
		// the break below. If it is NOT satisfied, the skipped evidence is now
		// DEMANDED: an artifactsFrom edge may be unsatisfied because the one
		// witness this step kept is not the collection the consumer needed.
		// The repair re-runs the truncated steps EXHAUSTIVELY. Marked steps
		// never stop early again in this verify, so the loop cannot livelock.
		//
		// The repair pass searches the same seeds as the truncated pass and
		// reaches no further, so it can recover evidence eager would have found
		// without ever finding evidence eager could not.
		if len(truncatedSteps) > 0 && !p.allStepsSatisfied(ctx, vo, resultsByStep) && valve.demand(truncatedSteps) {
			// The demanded evidence has not been examined yet, so "not
			// satisfied" is not a verdict this loop is entitled to settle on.
			continue
		}

		break
	}

	// Derived from the gate results before artifact pruning: a consumer whose
	// producer was never reached is exactly what pruning would remove.
	derived, err := p.deriveChainedSeeds(ctx, vo, trustBundles, resultsByStep)
	if err != nil {
		return nil, nil, nil, err
	}

	resultsByStep, err = p.verifyArtifacts(ctx, vo, resultsByStep)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to verify artifacts: %w", err)
	}
	p.pruneChainOrphans(ctx, vo, resultsByStep)

	// A policy is invalid when it declares nothing to verify — no steps AND no
	// external attestations. External-attestations-only policies (e.g. VSA-chain
	// gates) are valid after #39; they're verified in verifyExternalAttestations
	// which runs before this function returns control.
	if len(resultsByStep) == 0 && len(p.ExternalAttestations) == 0 {
		return nil, nil, nil, fmt.Errorf("policy has no steps or external attestations to verify")
	}

	return resultsByStep, used, derived, nil
}

// streamedVerdict labels the outcome recorded for one functionary-AUTHORIZED
// candidate while the stream was in flight.
type streamedVerdict int

const (
	streamedGatePassed streamedVerdict = iota
	streamedGateRejected
	// streamedWrongName: the gate skipped the candidate entirely — it is not
	// named for this step (F10; see gateOne).
	streamedWrongName
	// streamedHubSkip: the gate never ran — the fan-out tracker proved
	// mid-stream that the candidate can only be hub-rejected (fan-out counts
	// are monotone), so its gate verdict would be discarded anyway.
	streamedHubSkip
	// streamedDeferredGate: the gate has not run YET. Used when the step
	// declares AI policies and the fan-out guard is active: gate evaluation
	// makes external AI-server calls, and a provisional evaluation of a
	// candidate the final classification then hub-rejects would be an AI
	// request the batch path never makes. The candidate holds only its raw
	// signed payload (decoded bodies dropped); the gate runs post-admission
	// on a rehydrated copy. See verifyStepStreamed.
	streamedDeferredGate
)

// stepHasAiPolicies reports whether any of the step's required attestations
// carries AI policies — the side-effecting gate evaluations whose execution
// must wait for final fan-out admission on the streamed path.
func stepHasAiPolicies(step Step) bool {
	for _, att := range step.Attestations {
		if len(att.AiPolicies) > 0 {
			return true
		}
	}
	return false
}

// compactAwaitingGate strips the decoded bodies from a functionary-authorized
// candidate whose gate evaluation is deferred until fan-out admission. The
// raw signed payload (Envelope.Payload) is kept — it is the rehydration
// source the deferred gate decodes from — and Statement.Predicate is already
// nil (the source releases it once the payload is retained). Only the typed
// Collection is dropped, so a deferred candidate costs O(raw payload), not
// O(decoded bodies).
func compactAwaitingGate(c source.CollectionVerificationResult) source.CollectionVerificationResult {
	c.Collection = attestation.Collection{Name: c.Collection.Name}
	return c
}

// rehydrateAwaitingGate re-decodes the typed Collection from the retained
// signed payload — same bytes, same in-process registry, therefore the same
// typed result the inline gate would have seen. The stored Statement is kept
// as-is (Subject/Type/PredicateType from the source decode; Predicate nil),
// matching the inline gate's input exactly.
func rehydrateAwaitingGate(c source.CollectionVerificationResult) (source.CollectionVerificationResult, error) {
	stmt := intoto.Statement{}
	if err := json.Unmarshal(c.Envelope.Payload, &stmt); err != nil {
		return c, fmt.Errorf("rehydrate %s for deferred gate: failed to unmarshal statement: %w", c.Reference, err)
	}
	coll := attestation.Collection{}
	if err := json.Unmarshal(stmt.Predicate, &coll); err != nil {
		return c, fmt.Errorf("rehydrate %s for deferred gate: failed to unmarshal collection: %w", c.Reference, err)
	}
	c.Collection = coll
	return c, nil
}

// verifyStepStreamed is the INTERLEAVED per-candidate form of the step
// pipeline (#7572). For each candidate, as it streams from the source:
// signature verification (inside StreamingVerifiedSourcer), functionary
// triage (triageOne), the step gate (gateOne) and pass/reject compaction all
// complete before the next candidate's decoded body is materialized, so the
// verify peak is O(largest envelope) + O(compact results), not O(matching
// corpus). It produces the same StepResult as the batch path —
// checkFunctionaries → filterHubOnlyPassed → validateAttestations — with the
// same entry ordering (gate rejections, then functionary rejections, then
// hub rejections).
//
// Subject fan-out guard equivalence: the batch guard classifies hubs over
// the FULL functionary-authorized candidate set before any gate runs. Here
// candidates are gated as they arrive — before the full set is known — so
// gate verdicts are provisional: the final hub classification runs at end of
// stream over exactly the same authorized set (per-candidate closure
// intersections + counts accumulated by fanoutTracker), and a candidate it
// demotes has its gate verdict DISCARDED and replaced by the hub rejection,
// exactly as if the gate had never seen it. RecordedBackRefs are stamped at
// gate time, before the body is released, so a consumer of the Passed set sees
// the same edges as on the batch path (the engine itself no longer follows
// them).
//
// The one deliberate delta vs the batch order is COST, not output: a
// candidate whose hub-only status is not yet provable when it arrives is
// gate-evaluated even though the final classification may demote it. The
// tracker's provably-rejected fast path bounds that extra work at
// ~maxFanout gate evaluations per hub digest — and it is PURE work only:
// for steps carrying AI policies (external server calls) the entire gate is
// deferred until admission is final (deferGateForAI), so a hub-rejected
// candidate never triggers an AI request the batch path would not have made.
//
// LAZY STOP (minimum-witness Phase 1, lazyAllowed; default off). When the
// caller allows it AND the fan-out guard is inactive for this search, the
// stream is ABORTED at the first candidate the gate passes: one passing
// collection is all StepResult.Analyze, verifyArtifacts and allStepsSatisfied
// ever need (they are existential over Passed), so the remaining candidates
// are fetched, DSSE-verified and gated for nothing. The third return value
// reports the truncation so the depth loop's demand valve can un-truncate the
// step if the verify does not settle on that witness.
//
// The guard exclusion is not a convenience: hub classification counts
// candidates and counts only grow, so a truncated stream sees a SMALLER hub
// set and would admit candidates the full stream demotes. Those demotions are
// false rejects, so the divergence is FAIL→PASS — the direction a Phase whose
// contract is bit-identical verdicts must not take. It also means
// deferGateForAI (tracker-dependent) and streamedHubSkip are unreachable
// whenever the lazy stop is live.
func (p Policy) verifyStepStreamed(ctx context.Context, streamer source.StreamingVerifiedSourcer, step Step, vo *verifyOptions, trustBundles map[string]TrustBundle, stepCtx map[string]interface{}, attestations []string, lazyAllowed bool) (StepResult, int, bool, error) { //nolint:gocognit,gocyclo,funlen // one candidate's verify-triage-gate-compact lifecycle reads as a single pipeline; splitting it would scatter the per-candidate memory contract this function exists to enforce
	// authorizedCandidate is the compact per-candidate state retained while
	// the stream is in flight: the gate verdict, the closure-intersection
	// digests for the final fan-out classification, and the compacted
	// rejection material a hub demotion would need (captured post-triage,
	// exactly what the batch guard's compactHubReject reads). No decoded
	// bodies and no raw envelope bytes are retained here beyond what the
	// compacted verdicts themselves carry.
	type authorizedCandidate struct {
		verdict     streamedVerdict
		pc          PassedCollection
		gateReject  RejectedCollection
		hubMaterial source.CollectionVerificationResult
		digests     map[string]struct{}
		// deferred holds the candidate awaiting its gate run (raw payload
		// kept, decoded bodies dropped) when verdict == streamedDeferredGate.
		deferred source.CollectionVerificationResult
	}

	var authorized []authorizedCandidate
	var funcRejected []RejectedCollection
	tracker := newFanoutTracker(vo.subjectDigests, vo.maxSubjectFanout, vo.commitBinding, stepRequiredTypes(step))
	// AI policies make external server calls from inside the gate. With the
	// guard active, a provisional gate run on a candidate the final
	// classification later hub-rejects would be an AI request the batch path
	// never makes — so for AI-bearing steps the whole gate is deferred until
	// admission is final. Hub-rejected candidates make ZERO AI calls. The
	// cost is holding the raw payload of each not-provably-rejected
	// candidate until end of stream — bounded by ~(maxFanout+1) candidates
	// per hub digest plus the genuine closure evidence.
	deferGateForAI := tracker != nil && stepHasAiPolicies(step)
	candidates := 0
	// The fan-out guard and the lazy stop are mutually exclusive: see the
	// function doc. tracker == nil is the guard's own no-op condition
	// (newFanoutTracker), read here rather than recomputed so the two can
	// never drift apart.
	lazyStop := lazyAllowed && tracker == nil
	truncated := false

	cutoff := vo.cutoff.scoped()
	err := streamer.SearchStream(ctx, step.Name, vo.subjectDigests, attestations, func(cvr source.CollectionVerificationResult) error {
		candidates++
		triaged, rejected := step.triageOne(ctx, cutoff, cvr, trustBundles)
		if rejected != nil {
			funcRejected = append(funcRejected, *rejected)
			return nil
		}

		ac := authorizedCandidate{hubMaterial: compactRejected(triaged)}
		provablyRejected := false
		if tracker != nil {
			ac.digests, provablyRejected = tracker.add(triaged.CollectionEnvelope)
		}
		switch {
		case provablyRejected:
			ac.verdict = streamedHubSkip
		case deferGateForAI:
			ac.verdict = streamedDeferredGate
			ac.deferred = compactAwaitingGate(triaged)
		default:
			switch outcome, pc, rc := step.gateBound(ctx, triaged, vo, stepCtx); outcome {
			case gatePassed:
				ac.verdict, ac.pc = streamedGatePassed, pc
			case gateRejected:
				ac.verdict, ac.gateReject = streamedGateRejected, rc
			case gateWrongName:
				ac.verdict = streamedWrongName
			}
		}
		authorized = append(authorized, ac)
		// LAZY STOP: the step is satisfied — abort the stream. Everything the
		// verdict reads is existential over Passed, so the untouched
		// candidates cannot change it unless the verify fails to settle, in
		// which case the depth loop's demand valve re-runs this step
		// exhaustively.
		if lazyStop && ac.verdict == streamedGatePassed {
			truncated = true
			return errStepSatisfied
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStepSatisfied) {
		// The callback returns nothing but errStepSatisfied, so any other
		// error is the source's: the evidence could not be read, as on the
		// batch path's Search.
		return StepResult{}, 0, false, fmt.Errorf("%w: streaming step %q: %w", ErrEvidenceUnavailable, step.Name, err)
	}

	// An unread countersign record counts only on a collection this search's
	// fan-out guard and gate would keep (#25863).
	if cutoff.holding() {
		digests := make([]map[string]struct{}, len(authorized))
		for i, ac := range authorized {
			digests[i] = ac.digests
		}
		cutoff.settle(step, tracker, digests, vo.commitBinding, true)
	}

	// End of stream: final hub classification over the full authorized set,
	// then assembly in the batch path's entry order.
	result := StepResult{Step: step.Name}
	var hubRejected []RejectedCollection
	var hubs map[string]struct{}
	if tracker != nil {
		hubs = tracker.hubs()
	}
	for _, ac := range authorized {
		admitted := true
		var hubOnly []string
		if tracker != nil {
			admitted, hubOnly = classifyAdmission(ac.digests, hubs)
		}
		if !admitted {
			// Hub-suppressed candidates are reported, never silently
			// dropped, whichever provisional verdict they carried.
			hubRejected = append(hubRejected, RejectedCollection{
				Collection: compactHubReject(ac.hubMaterial),
				Reason:     hubRejectReason(hubOnly, vo.maxSubjectFanout),
			})
			continue
		}
		switch ac.verdict {
		case streamedGatePassed:
			result.Passed = append(result.Passed, ac.pc)
		case streamedGateRejected:
			result.Rejected = append(result.Rejected, ac.gateReject)
		case streamedWrongName:
			// Admitted but not named for this step: skipped, as in the batch
			// gate (F10).
		case streamedDeferredGate:
			// Admission is final — run the deferred gate (including its AI
			// evaluations) on the rehydrated candidate, in stream order,
			// exactly as the batch path gates its admitted set.
			full, rerr := rehydrateAwaitingGate(ac.deferred)
			if rerr != nil {
				// Fail closed: the payload decoded successfully at the
				// source, so this is unreachable for a real candidate.
				return StepResult{}, 0, false, rerr
			}
			switch outcome, pc, rc := step.gateBound(ctx, full, vo, stepCtx); outcome {
			case gatePassed:
				result.Passed = append(result.Passed, pc)
			case gateRejected:
				result.Rejected = append(result.Rejected, rc)
			case gateWrongName:
				// Skipped, as in the batch gate (F10).
			}
		case streamedHubSkip:
			// Impossible: a provably-rejected candidate cannot be admitted by
			// the final classification (counts are monotone). Fail closed
			// rather than silently dropping a candidate whose gate never ran.
			return StepResult{}, 0, false, fmt.Errorf("internal: hub-skipped candidate %s admitted by final fan-out classification", ac.hubMaterial.Reference)
		}
	}
	result.Rejected = append(result.Rejected, funcRejected...)
	result.Rejected = append(result.Rejected, hubRejected...)
	return result, candidates, truncated, nil
}

// searchExpansionIsMonotone reports whether the POLICY SHAPE is free of the
// one construct that makes step verification arbitrarily non-monotone in the
// discovered-collection set: Step.AttestationsFrom. It gates the depth loop's
// "already satisfied" early break.
//
// SCOPE — read this before relying on the name. It is a statement about the
// policy's shape, NOT a guarantee that widening the search cannot subtract
// from a verdict. The subject fan-out guard (filterHubOnlyPassed) makes
// verification non-monotone in the CANDIDATE set for every policy shape:
// admitting more authorized evidence can push a closure digest over the
// fan-out limit, classify it as a hub, and demote evidence that previously
// passed. Measured: the same subject and policy verify PASS with one
// envelope present and FAIL with six.
//
// The early break remains sound anyway, for a reason the original enumeration
// did not state. It fires only when every step is ALREADY satisfied, so it
// can never skip evidence that would rescue a failing step. What further
// expansion could do is demote a passing step — and only via the guard, whose
// demotions are false rejects by construction. Stopping early therefore
// preserves a verdict reached on evidence that was crypto-verified,
// functionary-authorized and gate-passed on its own merits; it cannot
// manufacture a pass.
//
// CONSEQUENCE, worth stating plainly: a verdict is no longer a pure function
// of (subject, policy). It depends on what else the corpus holds, in the
// false-reject direction. That is the accepted cost of bounding fan-out, and
// it is why a verdict cannot be safely cached and replayed against a
// different corpus state.
//
// The components below are monotone in the discovered-collection set, which
// is what makes AttestationsFrom the only shape-level exception:
//
//   - validateAttestations judges each collection independently (step.go); with
//     no cross-step context, one collection's verdict cannot be changed by the
//     presence of another.
//   - mergePassedCollections only appends, so StepResult.Passed grows monotonically.
//   - StepResult.Analyze is `len(Passed) > 0`. Its "errors lurking in a passed
//     collection" branch cannot fire, because validateAttestations routes any
//     collection carrying Errors to Rejected rather than Passed.
//   - verifyArtifacts accepts a step if ANY passed collection verifies, and
//     verifyCollectionArtifacts satisfies an artifactsFrom edge if ANY upstream
//     passed collection matches. Both are existential.
//   - Rejected collections never affect the verdict.
//
// The one exception is Step.AttestationsFrom. It feeds upstream steps' passed
// collections into Rego as evaluation input (buildStepRegoContext), and an
// arbitrary Rego module over that set need not be monotone — a rule asserting
// "exactly one upstream collection" flips from pass to fail as more collections
// are discovered. A policy that uses it must run the full search.
//
// Step.ExternalFrom is NOT an exception: external attestations are verified once,
// before the depth loop, against the policy's seed digests only, and verifySteps
// never mutates externalResults — so that Rego context is depth-invariant.
func (p Policy) searchExpansionIsMonotone() bool {
	for _, step := range p.Steps {
		if len(step.AttestationsFrom) > 0 {
			return false
		}
	}
	return true
}

// allStepsSatisfied reports whether every step currently has at least one passed
// collection whose artifacts also verify — i.e. whether the step-verification
// phase would already return a passing verdict.
//
// It answers exactly the question the final verdict will answer, by running the
// SAME convergence (convergeArtifactPruning) the verdict runs — on a CLONE, so
// nothing here mutates resultsByStep. That sharing is load-bearing rather than
// tidy: a predicate that judged the UNPRUNED results could see a step satisfied
// by a collection the verdict is about to prune, stop the depth loop, and then
// return FAIL — a false FAIL, because the next depth may hold a legitimate
// replacement for exactly that collection. Settlement and verdict must be
// decided on one view.
//
// The depth loop deliberately continues with the UNPRUNED results: a collection
// that cannot satisfy its artifact edge at this depth may still be the upstream
// that a later depth's evidence hangs off, so pruning must not be made
// permanent until the search is over.
//
// Cost: one clone plus one convergence per depth iteration, O(collections ×
// artifactsFrom edges). Bounded by the same cap as the verdict path.
func (p Policy) allStepsSatisfied(ctx context.Context, vo *verifyOptions, resultsByStep map[string]StepResult) bool {
	if len(p.Steps) == 0 {
		return false
	}

	// Cheap pre-check: a step with no adjudicated evidence at all can never be
	// settled, and this skips the clone for the common not-yet-satisfied case.
	for _, step := range p.Steps {
		if step.Optional {
			continue
		}
		result, ok := resultsByStep[step.Name]
		if !ok || !result.Analyze() {
			return false
		}
	}

	pruned := cloneStepResults(resultsByStep)
	p.convergeArtifactPruning(ctx, vo, p.sortedStepNames(), pruned)

	for _, step := range p.Steps {
		if !step.Optional && len(pruned[step.Name].Passed) == 0 {
			return false
		}
	}

	return true
}

// mergePassedCollections appends src onto dst while skipping any collection
// already present in dst (#5746, finding F12). Across depth iterations the same
// collection can be re-discovered once its subjects re-enter the search set;
// without de-duplication it would be appended once per iteration, inflating the
// passing-collection count in trust signals and the step_results UI. Identity
// is by content key (passedCollectionKey), so genuinely distinct collections
// are still preserved.
func mergePassedCollections(dst, src []PassedCollection) []PassedCollection {
	seen := make(map[string]struct{}, len(dst))
	for _, pc := range dst {
		seen[passedCollectionKeyOf(pc)] = struct{}{}
	}
	for _, pc := range src {
		key := passedCollectionKeyOf(pc)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		dst = append(dst, pc)
	}
	return dst
}

// passedCollectionKeyOf returns the collection's content identity: the
// pass-time payload key stamped at the gate (payloadContentKey — the raw
// signed payload bound to the verified-signer set), or, for collections that
// did not travel the byte-retaining gate path (direct construction in tests,
// legacy sources), the legacy statement-marshal key. The two are namespaced
// apart so they can never collide; within one verify every gate-produced
// collection carries the same key form, so dedup semantics are uniform.
func passedCollectionKeyOf(pc PassedCollection) string {
	if pc.contentKey != "" {
		return pc.contentKey
	}
	return passedCollectionKey(pc)
}

// mergeRejectedCollections appends src onto dst while skipping entries already
// present in dst — the Rejected-side counterpart of mergePassedCollections
// (#7572). Identity is rejectedCollectionKey: the statement/envelope content
// key PLUS the rejection reason, so the same collection rejected for a
// DIFFERENT reason at a later depth is preserved, while the byte-identical
// re-rejection an exclusion-less source produces every depth collapses to one
// entry. Rejected entries are diagnostic only — they never affect the verdict
// (see searchExpansionIsMonotone) — so de-duplication cannot change a
// verification outcome, only stop retaining one copy per replayed pass of a fully
// parsed envelope per rejection.
func mergeRejectedCollections(dst, src []RejectedCollection) []RejectedCollection {
	seen := make(map[string]struct{}, len(dst))
	for _, rc := range dst {
		seen[rejectedCollectionKey(rc)] = struct{}{}
	}
	for _, rc := range src {
		key := rejectedCollectionKey(rc)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		dst = append(dst, rc)
	}
	return dst
}

// diagnoseEmptyResultOnce is the depth loop's ONLY route to
// diagnoseEmptyCollectionResult, and the single place the #7572
// once-per-verify rule lives. It returns nil — diagnose nothing — when the
// step already carries results from an earlier depth.
//
// WHY THE RULE IS SOUND. The depth loop only ever WIDENS the digest set
// (vo.subjectDigests is appended to at the end of each iteration, never
// reset), so a step that matched something at depth N still matches it at
// depth N+1. An empty result at a later depth therefore means "nothing NEW
// was reached", not "this step has no evidence" — and re-answering the
// question the diagnostic asks would produce the same answer at a real cost.
// The probe is an UNFILTERED search: on a prod source it re-fetches and
// re-verifies every collection ever recorded under the step name (806
// candidate envelopes in the incident that opened #7572), and each repeat
// also appends another multi-line diagnostic rejection.
//
// WHY IT LIVES HERE RATHER THAN AT THE CALL SITES. It used to be inline at
// the batch call site only, and the streamed arm — which is the arm every
// PRODUCTION verify takes, because *source.VerifiedSource always satisfies
// StreamingVerifiedSourcer — silently had no guard at all: three probes per
// verify at the default search depth, against the batch arm's one. Nothing in
// the code made that second, unguarded call site visible. Routing both arms
// through one guarded function makes the un-guarded probe unreachable rather
// than merely discouraged; TestDiagnosticProbeIsReachableOnlyThroughTheDepthGuard
// fails if a third call site is ever added.
//
// It is verdict-safe by construction: it can only suppress a REJECTED entry,
// and rejections never contribute to a verdict (only StepResult.Passed does —
// see allStepsSatisfied and searchExpansionIsMonotone). It cannot suppress the
// FIRST diagnosis for a step, so every consumer that needs an ErrNoCollections
// to be present — judge-api's readiness classifier, most sharply — still sees
// exactly one.
//
// prior is resultsByStep[stepName] read WITHOUT the comma-ok. A step not yet
// in the map yields the zero StepResult, which has no Passed and no Rejected
// entries and so fails the predicate on its own; a separate "was it present"
// boolean would be a parameter no input can distinguish, and it is precisely
// that first-encounter case the batch arm's `continue` depends on — a step
// reaching verifyArtifacts with no entry in the results map is a hard error
// ("failed to find step %s in step results map"), so the guard MUST NOT be
// able to fire before a step has been recorded even once.
func diagnoseEmptyResultOnce(ctx context.Context, src source.VerifiedSourcer, stepName string, prior StepResult, suppliedDigests, attestations []string) error {
	if len(prior.Passed) > 0 || len(prior.Rejected) > 0 {
		return nil
	}
	return diagnoseEmptyCollectionResult(ctx, src, stepName, suppliedDigests, attestations)
}

// rejectedCollectionKey returns a stable content identity for a rejected
// collection. The collection identity reuses the passed-collection key
// derivation (statement + verified-signer set, with the deterministic
// envelope-content fallback for entries that never parsed a statement), and
// the rejection REASON is framed in so distinct failure modes never collapse.
// A nil reason (not produced today, but the type allows it) frames as empty.
func rejectedCollectionKey(rc RejectedCollection) string {
	collectionKey := passedCollectionKey(PassedCollection{Collection: rc.Collection})
	reason := ""
	if rc.Reason != nil {
		reason = rc.Reason.Error()
	}
	var buf bytes.Buffer
	writeFramed(&buf, []byte(collectionKey))
	writeFramed(&buf, []byte(reason))
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:])
}

// passedCollectionKey returns a stable content identity for a passed
// collection, used to de-duplicate the same collection re-discovered across
// depth iterations.
//
// Identity is the verified in-toto Statement (subject + predicateType +
// predicate) bound to the SET OF SIGNERS THAT ACTUALLY PASSED VERIFICATION
// (ValidFunctionaries), NOT the raw DSSE envelope bytes or the source
// reference. DSSE signatures cover only the payload, so keying on the envelope
// would let an attacker mutate/append unverified signature entries — or vary
// the source reference — to make the SAME verified collection hash to a new
// key and be counted twice; reference-based keying could likewise wrongly
// collapse genuinely distinct collections from a MultiSource. Keying on the
// verified signer identity is malleability-resistant (GHSA-c346-qp3r-53vf).
//
// Fields are length-prefix framed so field boundaries are unambiguous, and the
// signer key IDs are sorted so the identity is order-independent.
func passedCollectionKey(pc PassedCollection) string {
	cvr := pc.Collection

	stmt, err := json.Marshal(cvr.Statement)
	if err != nil {
		// Marshaling the statement should not fail (it is already-parsed JSON in
		// the verified path). If it does, fall back to a DETERMINISTIC,
		// content-derived key so identical collections still collapse and
		// distinct ones stay distinct — never a non-stable per-instance key.
		return passedCollectionFallbackKey(cvr)
	}

	// Collect the DISTINCT verified signer key IDs. The set (not the multiset)
	// is the identity: the same verifier can legitimately appear more than once
	// in ValidFunctionaries (e.g. accumulated across search-depth iterations),
	// and that must not change the collection's identity.
	seen := make(map[string]struct{}, len(cvr.ValidFunctionaries))
	keyIDs := make([]string, 0, len(cvr.ValidFunctionaries))
	for _, v := range cvr.ValidFunctionaries {
		kid, err := v.KeyID()
		if err != nil {
			return passedCollectionFallbackKey(cvr)
		}
		if _, ok := seen[kid]; ok {
			continue
		}
		seen[kid] = struct{}{}
		keyIDs = append(keyIDs, kid)
	}
	sort.Strings(keyIDs)

	buf := sha256.New()
	writeFramed(buf, stmt)
	for _, kid := range keyIDs {
		writeFramed(buf, []byte(kid))
	}
	sum := buf.Sum(nil)
	return hex.EncodeToString(sum)
}

// passedCollectionFallbackKey is the deterministic fallback identity used only
// when the verified Statement cannot be marshaled or a verified signer's KeyID
// cannot be derived — exceptional cases that do not occur in the standard
// verified path. It is derived from the DSSE envelope payload + signatures so
// it is stable (identical collections collapse, distinct collections do not),
// unlike a per-instance pointer key which would silently defeat de-duplication.
// It is namespaced so it can never collide with a normal identity key.
func passedCollectionFallbackKey(cvr source.CollectionVerificationResult) string {
	env := cvr.Envelope
	buf := sha256.New()
	writeFramed(buf, env.Payload)
	writeFramed(buf, []byte(env.PayloadType))
	for _, s := range env.Signatures {
		writeFramed(buf, []byte(s.KeyID))
		writeFramed(buf, s.Signature)
	}
	// When the envelope bytes were released upstream (VerifiedSource drops
	// payload/signatures from results), the hash above is content-free and
	// every exceptional candidate would collapse to ONE near-common key —
	// silently deduplicating DISTINCT collections. Bind the source reference
	// in that case: it may under-deduplicate across sources, which is the
	// safe direction (a duplicate survives; a distinct collection is never
	// swallowed).
	if len(env.Payload) == 0 && len(env.Signatures) == 0 {
		writeFramed(buf, []byte(cvr.Reference))
	}
	sum := buf.Sum(nil)
	return "fallback:" + hex.EncodeToString(sum)
}

// writeFramed writes b to buf prefixed with its big-endian uint64 length, so
// concatenated fields cannot be confused for one another when hashed.
// Callers supply only infallible in-memory writers (bytes.Buffer or hash.Hash).
func writeFramed(buf io.Writer, b []byte) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
	// bytes.Buffer and hash.Hash writes never fail.
	_, _ = buf.Write(lenBuf[:])
	_, _ = buf.Write(b)
}

// verifyExternalAttestations runs the external-attestation verification
// pass BEFORE step verification (see issue #39). For each declared external,
// it searches the source by predicate type + policy seed subjects,
// validates the envelope's verifiers against the external's Functionaries,
// and evaluates any RegoPolicies / AiPolicies against the attestor.
//
// A required external with zero matches yields ErrMissingExternalAttestation.
// A non-required external with zero matches is marked Skipped and passes.
// Individual envelope failures are recorded in Rejected; the external as a
// whole passes iff at least one Passed envelope is accumulated (or Skipped).
//
// steps nil decides every external but the signersFrom ones, before the
// steps; steps non-nil decides only the signersFrom ones, reading those steps.
func (p Policy) verifyExternalAttestations(ctx context.Context, vo *verifyOptions, trustBundles map[string]TrustBundle, steps map[string]StepResult) (map[string]ExternalResult, error) { //nolint:gocognit,gocyclo,funlen // per-envelope verification has irreducible branching (functionary match / rego / ai / success); each branch produces a distinct rejection path
	results := make(map[string]ExternalResult, len(p.ExternalAttestations))
	if len(p.ExternalAttestations) == 0 {
		return results, nil
	}

	// One search per predicate type, shared by every external of that type: a
	// source may return each statement once per verify (ArchivistaSource's
	// predicate seen-set), so a second search for the same type would judge
	// the second external on an empty candidate set.
	searched := make(map[string][]source.StatementEnvelope, len(p.ExternalAttestations))

	// Declared commit subjects, per predicate type. The shared search carries
	// every prefix declared for its type, so it can return what any of those
	// externals may admit; each external is then re-checked against its OWN
	// prefix below, so one external's opt-in never reaches another.
	commitSubjects := externalCommitSubjects(p.ExternalAttestations)

	// One related search per key for the whole verify (external_related.go).
	related := newRelatedCache()

	// The verifier's diff-identity facts, asked once (external_diff_identity.go).
	diff := diffIdentityFor(ctx, vo, p.ExternalAttestations)

	// Name order: the first failing required external is the one reported,
	// and a map range named a different one on every run.
	for _, name := range sortedNames(p.ExternalAttestations) {
		ext := p.ExternalAttestations[name]
		if ext.SubjectFrom != nil {
			// Keyed by evidence: decided after the steps (applySubjectFrom).
			continue
		}
		if ext.decidedAfterSteps() != (steps != nil) {
			// A signersFrom or attestationsFrom external is decided after
			// the steps, alone.
			continue
		}
		er := ExternalResult{Name: name}
		mergeBase, err := externalMergeBase(ctx, vo, name, ext)
		if err != nil {
			return results, err
		}
		// Nested semantics (external_latest.go): admitted candidates, latest decides.
		var cands []latestCandidate
		now := time.Now()

		// Search the legacy spelling too (e.g. SLSA provenance "v1.0" vs the
		// spec "v1", #9827), the equivalence step attestation matching
		// applies through LegacyAlternate. Key the shared search by the
		// canonical type, so two externals naming the two spellings share
		// one search instead of the second seeing an emptied candidate set.
		searchKey := attestation.ResolveLegacyType(ext.PredicateType)
		declared := commitSubjects[searchKey]
		envelopes, ok := searched[searchKey]
		if !ok {
			var err error
			envelopes, err = searchExternal(ctx, diff.searchOptions(vo, p.ExternalAttestations, searchKey, attestation.ResolveLegacyType), externalPredicateTypes(ext.PredicateType), declared)
			if err != nil {
				return results, fmt.Errorf("%w: failed to search external attestation %q: %w", ErrEvidenceUnavailable, name, err)
			}
			searched[searchKey] = envelopes
		}

		var peers []peerEntry
		var peersErr error
		if ext.Peers {
			peers, peersErr = admittedPeers(ctx, vo, name, ext, envelopes, declared, trustBundles, now)
		}

		// Listed commits are tried only when no candidate is about the head itself.
		carry := diff.forExternal(ctx, vo, name, ext, envelopes, declared, trustBundles, now)
		// Peers of a candidate bound to a listed commit are that commit's.
		boundPeers := map[string][]peerEntry{}
		boundPeersErr := map[string]error{}
		peersOf := func(bound *DiffIdentityFact, candVO *verifyOptions) ([]peerEntry, error) {
			if bound == nil {
				return peers, peersErr
			}
			if _, ok := boundPeers[bound.Commit]; !ok {
				boundPeers[bound.Commit], boundPeersErr[bound.Commit] = admittedPeers(ctx, candVO, name, ext, envelopes, declared, trustBundles, now)
			}
			return boundPeers[bound.Commit], boundPeersErr[bound.Commit]
		}

		for _, env := range envelopes {
			validFunctionaries, at, unbound, err := admitCandidate(ctx, vo, name, ext, env, declared, trustBundles, now)
			candVO, bound := vo, (*DiffIdentityFact)(nil)
			if unbound {
				if b := carry.rebind(ctx, vo, name, ext, env, declared, trustBundles, now); b != nil {
					validFunctionaries, at, unbound, err = b.valid, b.at, false, b.err
					candVO, bound = b.vo, &b.fact
				}
			}
			if unbound {
				er.Unbound = append(er.Unbound, RejectedExternal{Envelope: env, Reason: err})
				continue
			}
			if err != nil {
				er.Rejected = append(er.Rejected, RejectedExternal{Envelope: env, Reason: err})
				continue
			}

			mark := func(bool) {}
			if ext.latestDecides() {
				key := envelopeKey(env)
				mark = func(passed bool) { cands = append(cands, latestCandidate{key: key, at: at, passed: passed}) }
			}

			// Policy evaluation. External attestations are standalone —
			// their Rego input is the bare predicate (same shape as when a
			// step has no AttestationsFrom/ExternalFrom). Pass nil stepCtx.
			if env.Attestor == nil {
				er.Rejected = append(er.Rejected, RejectedExternal{Signers: validFunctionaries,
					Envelope: env,
					Reason:   fmt.Errorf("external attestation %q: envelope has no attestor", name),
				})
				mark(false)
				continue
			}

			if err := checkSLSAProvenance(env.Attestor, validFunctionaries, ext.PredicateType, env.Statement.PredicateType); err != nil {
				er.Rejected = append(er.Rejected, RejectedExternal{Signers: validFunctionaries, Envelope: env, Reason: err})
				// A refused latest candidate must still decide the external, or
				// an older admitted one would stand in for it.
				mark(false)
				continue
			}

			if err := checkVerdict(name, ext.AdmitFailedVerdicts, env.Statement.PredicateType, env.Envelope.Payload); err != nil {
				er.Rejected = append(er.Rejected, RejectedExternal{Signers: validFunctionaries, Envelope: env, Reason: err})
				mark(false)
				continue
			}

			regoCtx := externalSignerContext(ext, validFunctionaries, steps)
			if mergeBase != nil {
				regoCtx[mergeBaseContextKey] = mergeBase
			}
			if ext.DiffIdentity && diff != nil {
				regoCtx[diffIdentityContextKey] = diff.input(bound)
			}
			if bound != nil {
				// The merge base of the commit this candidate is bound to.
				regoCtx[mergeBaseContextKey] = map[string]interface{}{commitInputKey: bound.MergeBase}
			}
			if err := stepAttestationsInto(ext, steps, regoCtx); err != nil {
				er.Rejected = append(er.Rejected, RejectedExternal{Signers: validFunctionaries, Envelope: env, Reason: err})
				mark(false)
				continue
			}
			if ext.Peers {
				ps, psErr := peersOf(bound, candVO)
				if psErr != nil {
					er.Rejected = append(er.Rejected, RejectedExternal{Signers: validFunctionaries, Envelope: env, Reason: psErr})
					mark(false)
					continue
				}
				peersInto(env, ps, regoCtx)
			}
			if ext.Related != nil {
				if err := related.into(ctx, candVO, name, ext, env, envelopes, trustBundles, regoCtx); err != nil {
					er.Rejected = append(er.Rejected, RejectedExternal{Signers: validFunctionaries, Envelope: env, Reason: err})
					mark(false)
					continue
				}
			}
			if err := EvaluateRegoPolicyForPredicateType(env.Attestor, env.Statement.PredicateType, ext.RegoPolicies, regoCtx); err != nil {
				er.Rejected = append(er.Rejected, RejectedExternal{Signers: validFunctionaries, Envelope: env, Reason: err})
				mark(false)
				continue
			}

			aiResponses, err := EvaluateAIPolicyWithProvider(ctx, env.Attestor, ext.AiPolicies, vo.aiServerURL, vo.aiProvider)
			if err != nil {
				er.Rejected = append(er.Rejected, RejectedExternal{Signers: validFunctionaries,
					Envelope:    env,
					Reason:      err,
					AiResponses: aiResponses,
				})
				mark(false)
				continue
			}

			aiFailed := false
			for i, resp := range aiResponses {
				if resp.Status == AiStatusFail {
					policyName := ""
					if i < len(ext.AiPolicies) {
						policyName = ext.AiPolicies[i].Name
					}
					if policyName == "" {
						policyName = fmt.Sprintf("AI Policy %d", i+1)
					}
					er.Rejected = append(er.Rejected, RejectedExternal{Signers: validFunctionaries,
						Envelope:    env,
						Reason:      fmt.Errorf("external attestation %q: AI policy %q failed: %s", name, policyName, resp.Reason),
						AiResponses: aiResponses,
					})
					aiFailed = true
					break
				}
			}
			if aiFailed {
				mark(false)
				continue
			}
			mark(true)

			er.Passed = append(er.Passed, PassedExternal{
				Envelope:    env,
				AiResponses: aiResponses,
				Signers:     validFunctionaries,
			})
		}

		if ext.latestDecides() {
			decideLatest(&er, cands)
		}

		// Canonical order (external_assignments.go): the first passed
		// candidate, the recorded lists and the rejection text are functions
		// of content, not of the order the source returned rows in.
		sortExternalResult(&er)

		// Nothing about this verify's subject was found: every candidate, if
		// any, was unbound. Optional → Skipped; required → missing.
		if len(er.Passed) == 0 && len(er.Rejected) == 0 {
			if ext.Required {
				results[name] = er
				refused, omitted := externalCandidateDiagnostics(er.Unbound)
				return results, ErrMissingExternalAttestation{
					Name:              name,
					PredicateType:     ext.PredicateType,
					Unbound:           len(er.Unbound),
					RequestedSubjects: source.LabelSubjectDigests(vo.subjectDigests),
					Candidates:        len(envelopes),
					Refused:           refused,
					RefusedOmitted:    omitted,
				}
			}
			er.Skipped = true
			results[name] = er
			continue
		}

		// Passed count = 0 AND required, with candidates found and every one
		// rejected (functionary mismatch, signature, rego deny, ai deny).
		// Returning ErrMissingExternalAttestation here would mask the real
		// deny reason. Surface the rejection reasons instead.
		if len(er.Passed) == 0 && ext.Required {
			results[name] = er
			reasons := make([]error, 0, len(er.Rejected))
			for _, r := range er.Rejected {
				reasons = append(reasons, r.Reason)
			}
			refused, omitted := externalCandidateDiagnostics(er.Rejected)
			return results, ErrExternalAttestationRejected{
				Name:              name,
				PredicateType:     ext.PredicateType,
				Rejections:        reasons,
				RequestedSubjects: source.LabelSubjectDigests(vo.subjectDigests),
				Candidates:        len(envelopes),
				Refused:           refused,
				RefusedOmitted:    omitted,
			}
		}

		results[name] = er
	}

	return results, nil
}

// compactRejected strips the retained bodies from a REJECTED verification
// result before it is stored in StepResult.Rejected. On the prod corpus the
// step results held the full parsed Statement (multi-MB predicate
// json.RawMessage) AND the typed Collection (decoded material leaves) for
// every rejected candidate — ~85% of candidates on the incident corpus —
// making durable verify memory proportional to the corpus rather than to the
// evidence that passed (#7572).
//
// Rejected results are WRITE-ONLY downstream of the rejection decision. The
// audited reader set (every non-test consumer of StepResult.Rejected /
// RejectedCollection as of this change) reads ONLY:
//
//   - Reason                       — deny reasons, readiness classification
//     (errors.As on typed errors), trust-mismatch carriers, tests
//   - Collection.Reference         — deny reasons, step_results, VSA descriptors
//   - Collection.Collection.Name   — deny reasons, CLI failure rendering
//   - Collection.Warnings          — functionary-validate diagnostics surfaced
//     as supplementary deny reasons
//   - Collection.Errors            — envelope-level verification errors
//   - Collection.PayloadDigests    — the VSA's inputAttestations descriptors
//     for rejected evidence on a non-accepted verify
//
// (judge-api's leafFromRejection also probes Collection.Envelope.Signatures,
// but VerifiedSource releases those bytes before any rejection is recorded —
// verified.go releaseEnvelopeBytes — so that fallback is already nil on every
// policy-engine path; its live carrier is the typed error in Reason.)
//
// Everything else — Statement, the parsed Collection members, the Envelope —
// is dropped. A FRESH struct is built rather than niling fields on the copy
// so no retained slice can alias a larger backing allocation.
//
// The rejection Reason must be fully constructed BEFORE compaction: reasons
// routinely render statement subjects and collection contents, and those
// reads are part of the rejection decision, not post-decision consumption.
func compactRejected(c source.CollectionVerificationResult) source.CollectionVerificationResult {
	return source.CollectionVerificationResult{
		Errors:   c.Errors,
		Warnings: c.Warnings,
		CollectionEnvelope: source.CollectionEnvelope{
			Reference:      c.Reference,
			PayloadDigests: c.PayloadDigests,
			Collection:     attestation.Collection{Name: c.Collection.Name},
		},
	}
}

// compactPassed strips the DECODED bodies from a PASSED verification result,
// keeping the RAW signed payload (moved to PassedCollection.rawPayload by the
// caller) as the single rehydration source. On the prod corpus the decoded
// form — typed material leaves plus the raw predicate message — is ~2.9x the
// raw payload bytes, and a passing verify retained it for every passed
// candidate for the whole verify lifetime (#7572).
//
// KEPT (the audited post-decision reader set for passed collections):
//
//   - Verifiers / ValidFunctionaries / VerifiedTimestampsByKeyID — step
//     results, timestamp constraints, VSA construction, callers
//   - Warnings / Errors — StepResult.Analyze and deny-reason surfacing
//   - Reference / PayloadDigests — step results, VSA inputAttestations
//   - Statement.Type/Subject/PredicateType — diagnostics and the subject
//     fan-out guard's closure intersection (Predicate is already nil: the
//     source releases it once the payload is retained)
//   - Collection.Name — gate identity, deny reasons, callers
//   - Collection.RecordedBackRefs — normalized to the collection's full
//     BackRefs() so depth expansion reads identical edges post-compaction
//     (Collection.BackRefs prefers RecordedBackRefs)
//
// DROPPED: Collection.Attestations (typed attestors incl. decoded material
// leaves) and the Envelope (payload moves to rawPayload; signatures are
// already released). The three post-decision readers of the dropped data —
// verifyCollectionArtifacts' inline-leaf/materials checks, buildStepContext's
// cross-step Rego input, and the merge identity — rehydrate from rawPayload
// (hydratedCollection) or use the pass-time content key.
//
// A fresh struct is built rather than niling fields on the copy so no
// retained slice aliases a larger backing allocation.
func compactPassed(c source.CollectionVerificationResult) source.CollectionVerificationResult {
	return source.CollectionVerificationResult{
		Verifiers:                 c.Verifiers,
		ValidFunctionaries:        c.ValidFunctionaries,
		VerifiedTimestampsByKeyID: c.VerifiedTimestampsByKeyID,
		Errors:                    c.Errors,
		Warnings:                  c.Warnings,
		CollectionEnvelope: source.CollectionEnvelope{
			Reference:      c.Reference,
			PayloadDigests: c.PayloadDigests,
			Stored:         c.Stored,
			// PayloadType survives compaction: the payload/signature BYTES
			// were already released upstream (VerifiedSource), but the type
			// string is part of the serialized result contract
			// (PassedCollection.MarshalJSON reproduces the pre-compaction
			// JSON byte-identically, and dsse.Envelope serializes
			// payloadType unconditionally).
			Envelope: dsse.Envelope{PayloadType: c.Envelope.PayloadType},
			Statement: intoto.Statement{
				Type:          c.Statement.Type,
				Subject:       c.Statement.Subject,
				PredicateType: c.Statement.PredicateType,
			},
			Collection: attestation.Collection{
				Name:             c.Collection.Name,
				RecordedBackRefs: c.Collection.BackRefs(),
			},
		},
	}
}

// payloadContentKey is the pass-time content identity of a passed collection:
// the RAW SIGNED PAYLOAD bytes bound to the set of verified signer key IDs,
// length-prefix framed and namespaced apart from the legacy statement-marshal
// key. The payload IS the signed statement (subject + predicateType +
// predicate), so this binds strictly more than the legacy key's re-marshal of
// the parsed Statement — and it costs a hash instead of a multi-MB
// json.Marshal per merge (#7572; the passedCollectionKey re-marshal was a
// post-decision body re-reader). Computed BEFORE compaction while the
// verified payload is in hand; malleability reasoning is unchanged from
// passedCollectionKey (GHSA-c346-qp3r-53vf): signatures and source reference
// do not participate.
func payloadContentKey(cvr source.CollectionVerificationResult) string {
	seen := make(map[string]struct{}, len(cvr.ValidFunctionaries))
	keyIDs := make([]string, 0, len(cvr.ValidFunctionaries))
	for _, v := range cvr.ValidFunctionaries {
		if v == nil {
			continue
		}
		kid, err := v.KeyID()
		if err != nil {
			// Deterministic, content-derived degradation: bind the payload
			// alone. Never a per-instance key.
			continue
		}
		if _, ok := seen[kid]; ok {
			continue
		}
		seen[kid] = struct{}{}
		keyIDs = append(keyIDs, kid)
	}
	sort.Strings(keyIDs)
	buf := sha256.New()
	writeFramed(buf, cvr.Envelope.Payload)
	for _, kid := range keyIDs {
		writeFramed(buf, []byte(kid))
	}
	sum := buf.Sum(nil)
	return "payload:" + hex.EncodeToString(sum)
}

// checkFunctionaries checks to make sure the signature on each statement corresponds to a trusted functionary for
// the step the statement corresponds to
// triageTrustedCollection decides whether a signature-verified collection is
// accepted for the step. Returns nil to accept, or the rejection reason.
// Two gates run here, in order:
//  1. Functionary match — at least one verifier must have matched an allowed
//     functionary; the per-functionary failures captured as warnings are
//     surfaced so the operator sees WHY each one rejected the cert.
//  2. TimestampConstraint — the step's time-interval requirement, enforced
//     against the RFC3161 TSA-VERIFIED signing time. This runs only after a
//     functionary matched: an unsigned/untrusted envelope is already rejected,
//     and the constraint must judge the trusted time, not a self-asserted one.
//     Fail-closed when the collection carries no verified TSA timestamp.
//     Under EnforceTimestampSignerFreshness, maxAge/notBefore need a signer whose
//     credential bounds the signing time from below (checkTimestampConstraint).
func (step Step) triageTrustedCollection(statement source.CollectionVerificationResult) error {
	if len(statement.ValidFunctionaries) == 0 {
		return ErrNoFunctionaryMatched{Step: step.Name, Warnings: statement.Warnings}
	}

	if err := step.checkTimestampConstraint(statement, time.Now()); err != nil {
		return fmt.Errorf("timestamp constraint failed for step %s: %w", step.Name, err)
	}

	return nil
}

func (step Step) checkFunctionaries(ctx context.Context, cutoff *algorithmCutoff, statements []source.CollectionVerificationResult, trustBundles map[string]TrustBundle) StepResult {
	result := StepResult{Step: step.Name}
	for i := range statements {
		triaged, rejected := step.triageOne(ctx, cutoff, statements[i], trustBundles)
		statements[i] = triaged
		if rejected != nil {
			result.Rejected = append(result.Rejected, *rejected)
		} else {
			result.Passed = append(result.Passed, PassedCollection{Collection: triaged})
		}
	}

	return result
}

// triageOne runs the per-candidate functionary triage — placeholder-error
// surfacing, predicate-type check, functionary validation (accumulating
// per-functionary failure warnings and ValidFunctionaries on the returned
// copy), and triageTrustedCollection. Extracted from the checkFunctionaries
// loop body so the interleaved per-candidate pipeline (verifyStepStreamed)
// and the batch path share one triage implementation. Exactly one outcome
// applies: a non-nil rejection, or the returned statement is
// functionary-AUTHORIZED for this step.
func (step Step) triageOne(ctx context.Context, cutoff *algorithmCutoff, statement source.CollectionVerificationResult, trustBundles map[string]TrustBundle) (source.CollectionVerificationResult, *RejectedCollection) { //nolint:gocognit
	// If the caller supplied a placeholder result carrying an authoritative
	// error (e.g. ErrNoCollections when the source returned zero matches),
	// surface that error directly instead of misclassifying the empty
	// statement as a bad predicate type. The predicate-type check below
	// would otherwise swallow the real reason and produce a misleading
	// "predicate type  is not a collection predicate type" error.
	if len(statement.Errors) > 0 && len(statement.Verifiers) == 0 && len(statement.Envelope.Payload) == 0 && statement.Statement.PredicateType == "" {
		reason := errors.Join(statement.Errors...)
		return statement, &RejectedCollection{Collection: compactRejected(statement), Reason: reason}
	}

	// Check that the statement contains a predicate type that we accept.
	// A statement with the wrong predicate type must be rejected and must
	// NOT proceed to functionary validation — otherwise it could appear in
	// both the Passed and Rejected lists.
	if !attestation.IsCollectionType(statement.Statement.PredicateType) {
		log.Debugf("policy: rejecting collection ref=%s: predicateType=%q (expected %q, %q or %q), payload len=%d, errors=%v",
			statement.Reference, statement.Statement.PredicateType, attestation.CollectionType, attestation.CollectionTypeV02, attestation.LegacyCollectionType, len(statement.Envelope.Payload), statement.Errors)
		return statement, &RejectedCollection{Collection: compactRejected(statement), Reason: fmt.Errorf("predicate type %v is not a collection predicate type", statement.Statement.PredicateType)}
	}
	// A v0.1 collection must mean what it always meant, and a v0.2 failure
	// record must stay a name and a fixed class (#10618).
	if err := statement.Collection.ValidateFailedAttestors(statement.Statement.PredicateType); err != nil {
		return statement, &RejectedCollection{Collection: compactRejected(statement), Reason: err}
	}

	if len(statement.Verifiers) == 0 {
		// No verifiers means the envelope's signature(s) failed to verify
		// upstream (source.VerifiedSource records the cause in Errors). Carry
		// those underlying errors into the rejection Reason so a typed
		// diagnostic — e.g. dsse.TrustNameKeyMismatchError wrapped in
		// ErrNoMatchingSigs — survives errors.As at the top-level CLI error
		// instead of being flattened to the bare "no verifiers present" text.
		//
		// The upstream cause leads (#24940): the generic text told the
		// operator nothing and pushed the reason (which keyids no trusted
		// key verified) to a continuation line. It is kept after the cause
		// for the readers that match it (web's summarizeReasons).
		reason := fmt.Errorf("no verifiers present to validate against collection verifiers")
		if len(statement.Errors) > 0 {
			reason = errors.Join(errors.Join(statement.Errors...), reason)
		}
		return statement, &RejectedCollection{Collection: compactRejected(statement), Reason: reason}
	}

	for _, verifier := range statement.Verifiers {
		for _, functionary := range step.Functionaries {
			if err := functionary.Validate(verifier, trustBundles); err != nil {
				statement.Warnings = append(statement.Warnings, fmt.Sprintf("failed to validate functionary of KeyID %s in step %s: %s", functionary.PublicKeyID, step.Name, err.Error()))
				continue
			} else {
				statement.ValidFunctionaries = append(statement.ValidFunctionaries, verifier)
			}
		}
	}

	// The algorithm cutoff decides each matched signer before anything
	// counts it: a refused one leaves, so the match, the threshold, the gate
	// and every cross-step read see admitted signers only (#25757).
	statement, unread, refused := cutoff.admit(ctx, statement)
	reason := step.triageTrustedCollection(statement)
	if reason == nil {
		reason = step.checkThreshold(statement, trustBundles, time.Now())
	}
	cutoff.hold(step, unread, reason == nil, trustBundles)
	if reason != nil {
		return statement, &RejectedCollection{Collection: compactRejected(statement), Reason: withCutoffRefusal(reason, refused)}
	}
	return statement, nil
}

// verifyArtifacts will check the artifacts (materials+products) of the step referred to by `ArtifactsFrom` against the
// materials of the original step.  This ensures file integrity between each step.
//
// v0.3: the artifactsFrom chain is verified entirely from the Merkle leaves
// inlined in (and signed by) each collection envelope. There is no off-envelope
// chain sidecar — inline leaves are the sole trust path, and a leaf-less
// collection with no inline materials fails closed.
func (p Policy) verifyArtifacts(ctx context.Context, vo *verifyOptions, resultsByStep map[string]StepResult) (map[string]StepResult, error) { //nolint:gocognit
	// Deterministic step order (#7572 read, design §10.6). This loop CLEARS
	// result.Passed for a step whose artifacts fail, and a step whose
	// artifactsFrom edge points at a cleared step reads a DIFFERENT upstream
	// depending on which of the two was processed first: with the upstream
	// intact it compares digests and can be accepted, after the clear it fails
	// with "has no passed collections". Ranging a Go map therefore made
	// FAIL-path step_results differ from run to run on the same corpus — a
	// downstream step could be recorded as passed on one run and rejected on
	// the next. Verdicts were never affected (the AND over Analyze() forces
	// FAIL either way, because the step that failed its own artifacts is
	// always cleared), but the recorded content was not reproducible.
	//
	// The order comes from sortedStepNames — a name sort, not topologicalSort;
	// see that function for why.
	stepNames := p.sortedStepNames()
	lookupUnavailable := vo.verifiedSource != nil && !source.FindsAllProducers(vo.verifiedSource)

	// Steps that arrived with nothing to check. Recorded ONCE, before the fixed
	// point, so the "no passed collections present" message stays reserved for
	// evidence that was never there — a step the fixed point CLEARS below gets
	// the richer "failed to verify artifacts: <reasons>" rejection instead, and
	// never both.
	for _, stepName := range stepNames {
		step := p.Steps[stepName]
		if len(resultsByStep[step.Name].Passed) > 0 {
			continue
		}
		result, ok := resultsByStep[step.Name]
		if !ok {
			return nil, fmt.Errorf("failed to find step %s in step results map", step.Name)
		}
		result.Rejected = append(result.Rejected, RejectedCollection{Reason: ErrNoPassedCollections{
			Step:                      step.Name,
			ProducerLookupUnavailable: lookupUnavailable && p.isArtifactsFromProducer(step.Name),
		}})
		resultsByStep[step.Name] = result
	}

	p.convergeArtifactPruning(ctx, vo, stepNames, resultsByStep)

	return resultsByStep, nil
}

// sortedStepNames returns the step-map keys in a total, stable order.
//
// A NAME SORT, deliberately, not topologicalSort. topologicalSort orders by
// AttestationsFrom, while the edge that governs artifact verification is
// artifactsFrom. Validate now refuses artifactsFrom cycles too (#9813), but
// verifyArtifacts is also driven directly on unvalidated policies (tests,
// allStepsSatisfied's clone), so it keeps an order that is defined for any
// graph rather than depending on the validator having run.
//
// What this order protects is REASON determinism, and that needs only SOME
// fixed total order, not a dependency-correct one: the artifact fixed point
// converges the passed/rejected classification regardless of order, but the
// recorded rejection TEXT differs depending on whether a step was judged before
// or after its provider was cleared. A sort over the step-map keys is total,
// always defined, and cheaper than a topological walk.
//
// (topologicalSort was also unstable until #7958 gave it name tie-breaks; that
// was a second reason and is now moot. The reason above is the one that
// survives. TestVerifyArtifacts_TopologicalSortIsStable pins the #7958 fix.)
//
// Keys, not Step.Name: keys are unique by construction, so the order has no
// ties.
func (p Policy) sortedStepNames() []string {
	stepNames := make([]string, 0, len(p.Steps))
	for name := range p.Steps {
		stepNames = append(stepNames, name)
	}
	sort.Strings(stepNames)
	return stepNames
}

// convergeArtifactPruning runs pruneInvalidArtifactCollections over
// resultsByStep until nothing reclassifies, MUTATING it in place.
//
// This is the single definition of "which collections survive artifact
// verification", and it has exactly two callers on purpose: verifyArtifacts,
// which computes the final verdict, and allStepsSatisfied, which decides
// whether the depth loop may stop early. Those two MUST agree — a predicate
// that settles on a view the verdict is about to prune stops the search on
// evidence that is about to be discarded, manufacturing a false FAIL when a
// later depth held a legitimate replacement. Sharing the convergence rather
// than mirroring its logic makes that drift unrepresentable.
//
// Termination: Passed sets only ever shrink (nothing re-populates them), so
// each pass that changes anything permanently removes at least one COLLECTION.
// The total number of passed collections is therefore the upper bound on
// reaching the fixed point, and the cap makes that structural: even a
// mutually-referencing artifactsFrom pair, which Validate refuses, could never
// spin. The +1 pays for the
// final pass that observes no change.
func (p Policy) convergeArtifactPruning(ctx context.Context, vo *verifyOptions, stepNames []string, resultsByStep map[string]StepResult) {
	totalPassed := 0
	for _, stepName := range stepNames {
		totalPassed += len(resultsByStep[p.Steps[stepName].Name].Passed)
	}

	for i := 0; i <= totalPassed; i++ {
		if !p.pruneInvalidArtifactCollections(ctx, vo, stepNames, resultsByStep) {
			return
		}
	}
}

// cloneStepResults copies the map and the Passed/Rejected slices of each entry
// so a caller can run the pruning convergence speculatively without touching
// the real results. The slices are re-allocated rather than shared: the
// convergence appends to Rejected, and append into a shared backing array would
// scribble past the original's length.
//
// The collections themselves are shared — the convergence never mutates a
// collection, only which of them a step holds.
func cloneStepResults(src map[string]StepResult) map[string]StepResult {
	out := make(map[string]StepResult, len(src))
	for name, r := range src {
		clone := r
		clone.Passed = append([]PassedCollection(nil), r.Passed...)
		clone.Rejected = append([]RejectedCollection(nil), r.Rejected...)
		out[name] = clone
	}
	return out
}

// pruneInvalidArtifactCollections runs ONE pass of verifyArtifacts' fixed point
// and reports whether it reclassified anything.
//
// It MUTATES resultsByStep, and verifyCollectionArtifacts reads the Passed sets
// of the steps named in artifactsFrom, which is what makes a single pass
// unsound in two distinct ways:
//
//   - STEP ordering. A consumer visited before its provider validates against
//     the provider's still-populated evidence, is accepted, and then stays
//     accepted after the provider is rejected — recorded evidence whose
//     provenance chain is broken. Sorting the steps made that reproducible but
//     not correct: it merely fixed WHICH policies lose, namely every one whose
//     lexical order opposes its artifactsFrom order. Only re-running to
//     convergence removes the order dependence from the outcome.
//
//   - SIBLING collections. Judging a step as a whole is fail-open for its own
//     siblings: one valid collection would keep the step accepted while the
//     invalid ones rode along inside Passed, where a downstream artifactsFrom
//     edge could match against them and satisfy itself off a collection whose
//     own chain is broken — and because the step's classification never
//     changed, the fixed point would never revisit it. So each collection is
//     judged on its own and individually-invalid ones leave Passed even when a
//     sibling keeps the step accepted. Downstream edges therefore only ever see
//     surviving collections.
//
// The caller's name sort fixes the order WITHIN a pass, which is what keeps the
// recorded reason text reproducible (the outcome converges either way, but the
// reason a collection was rejected does not).
func (p Policy) pruneInvalidArtifactCollections(ctx context.Context, vo *verifyOptions, stepNames []string, resultsByStep map[string]StepResult) bool {
	changed := false

	for _, stepName := range stepNames {
		// step.Name (not stepName) stays the lookup key, exactly as the
		// original map-range form did.
		step := p.Steps[stepName]
		result := resultsByStep[step.Name]

		// Already settled: an empty Passed set cannot recover, and its
		// rejection is already recorded.
		if len(result.Passed) == 0 {
			continue
		}

		surviving := make([]PassedCollection, 0, len(result.Passed))
		perCollection := []RejectedCollection{}
		reasons := []error{}
		for _, collection := range result.Passed {
			err := verifyCollectionArtifacts(ctx, vo, step, collection, resultsByStep)
			if err == nil {
				surviving = append(surviving, collection)
				continue
			}
			reasons = append(reasons, err)
			perCollection = append(perCollection, RejectedCollection{
				Collection: compactRejected(collection.Collection),
				Reason:     fmt.Errorf("failed to verify artifacts for step %s: %w", step.Name, err),
			})
		}

		if len(surviving) == len(result.Passed) {
			continue
		}

		// can't address the map fields directly so have to make a copy and overwrite
		if len(surviving) > 0 {
			// The step stands on its remaining evidence; only the invalid
			// collections are pruned, each recorded with its own reason.
			result.Passed = surviving
			result.Rejected = append(result.Rejected, perCollection...)
		} else {
			// Nothing survives. Keep the aggregate step-level rejection this
			// function has always produced in that case, rather than N
			// per-collection entries, so the message consumers already parse
			// is unchanged.
			reject := RejectedCollection{Reason: fmt.Errorf("failed to verify artifacts for step %s: ", step.Name)}
			for _, reason := range reasons {
				reject.Reason = errors.Join(reject.Reason, reason)
			}
			result.Rejected = append(result.Rejected, reject)
			result.Passed = []PassedCollection{}
		}

		resultsByStep[step.Name] = result
		changed = true
	}

	return changed
}

// hydrateDownstreamMaterials prepares the downstream collection for the
// artifactsFrom chain compare: it rehydrates the typed attestors from the
// retained signed payload, verifies the inline leaves against the signed root,
// resolves any detached leaf manifest, and returns the collection alongside its
// materials map.
//
// Every step fails CLOSED, and the returned error is already the
// ErrVerifyArtifactsFailed the caller would have built, so the reason strings
// reaching a verdict are unchanged.
func hydrateDownstreamMaterials(vo *verifyOptions, step Step, passedCollection PassedCollection) (attestation.Collection, map[string]cryptoutil.DigestSet, error) {
	// Rehydrate the downstream collection's typed attestors from the retained
	// raw signed payload (gate-time compaction dropped the decoded bodies).
	// Uncompacted collections come back as stored. Fail CLOSED on a
	// rehydration error: an artifact chain that cannot re-read its own signed
	// materials must not pass.
	downstream, err := passedCollection.chainCollection()
	if err != nil {
		return downstream, nil, ErrVerifyArtifactsFailed{Reasons: []string{err.Error()}}
	}
	// Verify + cap the downstream collection's inline leaves BEFORE rehydrating
	// its materials map. For v0.3 inline predicates the materials are
	// attacker-supplied until the leaves reconstruct to the signed root, and the
	// MaxLeaves cap inside VerifyInlineLeaves must fire before any O(N)
	// allocation (Materials() builds an N-entry map). Doing it once up-front also
	// guarantees compareArtifacts only ever runs on signed-root-consistent data.
	if err := downstream.VerifyInlineLeaves(); err != nil {
		return downstream, nil, ErrVerifyArtifactsFailed{
			Reasons: []string{fmt.Sprintf("step %s inline leaves: %v", step.Name, err)},
		}
	}
	// Resolve any DETACHED leaf manifest before reading the materials map.
	//
	// This runs only when the downstream predicate actually says it published
	// one (ManifestsPending is decided from the signed predicate alone, with no
	// network access). An inline collection — today's default, and every v0.3
	// envelope minted so far — never enters this branch at all.
	//
	// The three failure modes are kept apart deliberately, because collapsing
	// them is how "the store was briefly unreachable" and "someone signed a
	// root that does not match its leaves" end up looking the same in a
	// verdict. `vo.materialManifests` supplies candidates from the envelopes the
	// verifier ALREADY holds; there is no new fetch path.
	if downstream.ManifestsPending() {
		if err := downstream.HydrateManifests(manifestLookup(vo)); err != nil {
			return downstream, nil, ErrVerifyArtifactsFailed{
				Reasons: []string{fmt.Sprintf("step %s material manifest: %v", step.Name, err)},
			}
		}
	}
	if len(step.ArtifactsFrom) > 0 {
		if err := downstream.ResolveInventories(inventoryLookup(vo), "material"); err != nil {
			return downstream, nil, ErrVerifyArtifactsFailed{Reasons: []string{fmt.Sprintf("step %s inventory: %v", step.Name, err)}}
		}
		if paths := downstream.ConflictingArtifacts(false); len(paths) > 0 {
			return downstream, nil, ErrVerifyArtifactsFailed{Reasons: []string{conflictingArtifactsReason("step "+step.Name+" materials", paths)}}
		}
	}
	return downstream, downstream.Materials(), nil
}

// leaflessChainReason explains why a downstream collection with no inline
// material leaves cannot satisfy artifactsFrom. The verdict is the same
// fail-closed refusal either way; only the diagnosis differs. When the
// producer SIGNED that it withheld the leaves, that is an expected, benign
// condition with a one-line remedy, and reporting it as generic "leaf-less"
// would send the reader hunting for corruption that is not there.
func leaflessChainReason(downstream attestation.Collection, stepName, artifactsFrom string) string {
	if downstream.MaterialManifestWithheld() {
		return fmt.Sprintf("step %s carries no verified chain: the producer signed manifestUploaded=false, so its material leaves were deliberately not published and cannot satisfy artifactsFrom %s. Re-run the producing step with `cilock run --material-manifest`.", stepName, artifactsFrom)
	}
	return fmt.Sprintf("step %s carries no verified chain: the collection is leaf-less (no inline material leaves), so its empty material set is unverified and cannot satisfy artifactsFrom %s", stepName, artifactsFrom)
}

func verifyCollectionArtifacts(_ context.Context, vo *verifyOptions, step Step, passedCollection PassedCollection, collectionsByStep map[string]StepResult) error { //nolint:gocognit,gocyclo // inline-leaf chain compare shares a reason-tracking trail across the artifactsFrom loop; splitting obscures the failure-reason trail
	reasons := []string{}
	collection := passedCollection.Collection
	downstream, mats, err := hydrateDownstreamMaterials(vo, step, passedCollection)
	if err != nil {
		return err
	}
	// covered collects every artifact path of every upstream collection that
	// passed the per-edge compare, across ALL artifactsFrom edges, for the
	// AllowedUntracked (#9815) and RequiredArtifacts (#9946) checks after the
	// loop.
	covered := make(map[string]struct{})
	for _, artifactsFrom := range step.ArtifactsFrom {
		refResult, ok := collectionsByStep[artifactsFrom]
		if !ok {
			reasons = append(reasons, fmt.Sprintf("step %q referenced in artifactsFrom does not exist in results", artifactsFrom))
			return ErrVerifyArtifactsFailed{Reasons: reasons}
		}

		if len(refResult.Passed) == 0 {
			reasons = append(reasons, fmt.Sprintf("step %q referenced in artifactsFrom has no passed collections", artifactsFrom))
			return ErrVerifyArtifactsFailed{Reasons: reasons}
		}

		accepted := make([]source.CollectionVerificationResult, 0)
		for _, testCollection := range refResult.Passed {
			// Inline-leaves path (v0.3 — the ONLY trust path; the off-envelope
			// chain sidecar was removed). The upstream products and downstream
			// materials are rehydrated from Merkle leaves embedded in — and
			// signed by — each collection envelope, so the artifactsFrom chain
			// verifies entirely from the signed predicate. Before trusting that
			// rehydrated data we confirm the leaves reconstruct to their signed
			// roots: the signature covers the leaves, but this guards against a
			// signer (or bug) committing a root that doesn't match the leaves,
			// which would otherwise let the chain compare run on attacker-chosen
			// data.
			upstream, uerr := testCollection.chainCollection()
			if uerr != nil {
				collection.Warnings = append(collection.Warnings, fmt.Sprintf("upstream step %s for step %s: %v", artifactsFrom, step.Name, uerr))
				reasons = append(reasons, fmt.Sprintf("upstream step %s: %v", artifactsFrom, uerr))
				continue
			}
			if err := upstream.VerifyInlineLeaves(); err != nil {
				collection.Warnings = append(collection.Warnings, fmt.Sprintf("upstream step %s inline leaves for step %s: %v", artifactsFrom, step.Name, err))
				reasons = append(reasons, fmt.Sprintf("upstream step %s inline leaves: %v", artifactsFrom, err))
				continue
			}
			// Artifacts merges materials and products in BOTH modes. Dropping
			// unavailable materials could hide a mismatch behind a matching product.
			if reason := resolveUpstreamArtifacts(vo, &upstream, artifactsFrom); reason != "" {
				reasons = append(reasons, reason)
				continue
			}

			// Vacuous-pass defense (CVE class for v0.3): compareArtifacts matches
			// by path, so an EMPTY downstream materials map passes trivially. With
			// the chain sidecar gone, inline leaves are the SOLE trust path, so we
			// fail closed UNCONDITIONALLY when the collection is leaf-less — i.e.
			// its empty Materials() is merely unknown rather than an authoritative
			// signed commitment. A collection that inlines its material leaves
			// (even an empty set) has committed, via the signed predicate, that it
			// consumed nothing; that is a verified fact, not a bypass, so it
			// satisfies the chain without any flag. This lets an isolated-workingdir
			// build step (which records no materials) verify while a leaf-less
			// attestation always fails closed.
			if len(mats) == 0 && !downstream.HasInlineMaterials() {
				reasons = append(reasons, leaflessChainReason(downstream, step.Name, artifactsFrom))
				continue
			}

			arts := upstream.Artifacts()
			// compareEdge refuses signed read conflicts (material/v0.4)
			// before compareArtifacts compares the leaves.
			if err := compareEdge(downstream.MaterialConflicts(), mats, arts); err != nil {
				collection.Warnings = append(collection.Warnings, fmt.Sprintf("failed to verify artifacts for step %s: %v", step.Name, err))
				reasons = append(reasons, err.Error())
				continue
			}

			// Strict-mode (opt-in, default OFF — see WithRequireAllArtifacts):
			// fail closed if the upstream step produced an artifact the
			// downstream step does not consume as a material. compareArtifacts
			// only logs these (warn) for backward compatibility; under strict
			// mode an unconsumed/extra artifact is a hard chain-of-custody
			// failure (potential supply-chain injection).
			if vo != nil && vo.requireAllArtifacts {
				if extra := extraArtifacts(mats, arts); len(extra) > 0 {
					err := ErrUnconsumedArtifacts{Step: step.Name, ArtifactsFrom: artifactsFrom, Paths: extra}
					collection.Warnings = append(collection.Warnings, err.Error())
					reasons = append(reasons, err.Error())
					continue
				}
			}

			for p := range arts {
				covered[p] = struct{}{}
			}
			accepted = append(accepted, testCollection.Collection)
		}

		if len(accepted) <= 0 {
			return ErrVerifyArtifactsFailed{Reasons: reasons}
		}
	}

	if err := checkAllowedUntracked(step, mats, covered); err != nil {
		return err
	}
	return checkConflictsThenRequired(step, downstream.MaterialConflicts(), mats, covered)
}

// resolveUpstreamArtifacts resolves an upstream collection's inventories for
// Artifacts() and returns why it cannot serve the chain compare, or "".
func resolveUpstreamArtifacts(vo *verifyOptions, upstream *attestation.Collection, artifactsFrom string) string {
	if err := upstream.ResolveInventories(inventoryLookup(vo), "all"); err != nil {
		return fmt.Sprintf("upstream step %s inventory: %v", artifactsFrom, err)
	}
	if paths := upstream.ConflictingArtifacts(true); len(paths) > 0 {
		return conflictingArtifactsReason("upstream step "+artifactsFrom+" artifacts", paths)
	}
	return ""
}

// conflictingArtifactsReason refuses a collection two of whose attestors
// report one path with different digests (Collection.ConflictingArtifacts):
// the merged map the chain compare reads keeps only one of them (#12402).
func conflictingArtifactsReason(what string, paths []string) string {
	const shown = 5
	list := paths
	if len(list) > shown {
		list = list[:shown]
	}
	return fmt.Sprintf("%s: two attestors of one collection report different digests for %d path(s) %v; "+
		"the chain compare could read only one of them, so this evidence is refused as ambiguous", what, len(paths), list)
}

// The empty-collection diagnostic (diagnoseEmptyCollectionResult and its
// bounded source probe) lives in diagnose.go.

func compareArtifacts(mats map[string]cryptoutil.DigestSet, arts map[string]cryptoutil.DigestSet) error {
	overlap := 0
	for path, mat := range mats {
		art, ok := arts[path]
		if !ok {
			continue
		}

		overlap++
		if !mat.Equal(art) {
			return ErrMismatchArtifact{
				Artifact: art,
				Material: mat,
				Path:     path,
			}
		}
	}

	// An artifactsFrom edge means the downstream materials came from the
	// upstream artifacts. If the step consumed materials but none of them came
	// from the referenced step (zero shared paths), nothing actually flowed
	// between the steps and the comparison would otherwise pass vacuously, so
	// reject it (GHSA-vmvj-p3hw-39q3).
	//
	// An empty material set is intentionally NOT rejected here: a leaf-less
	// (unknown) empty set is already rejected by the caller before this point,
	// so an empty set reaching compareArtifacts is an authoritative, signed
	// "consumed nothing" claim that legitimately satisfies the chain.
	if len(mats) > 0 && overlap == 0 {
		return ErrNoArtifactOverlap{}
	}

	// Warn about artifacts that appear in the producing step but not in the
	// consuming step's materials. Extra artifacts could indicate supply chain
	// injection — a file added to a step's output that nobody downstream
	// checks. We log rather than error here to avoid breaking existing
	// deployments; strict-mode enforcement (fail-closed) is opt-in at the
	// caller via WithRequireAllArtifacts (see verifyCollectionArtifacts).
	for _, path := range extraArtifacts(mats, arts) {
		log.Debugf("artifact %q present in producing step but not consumed as material by the verifying step", path)
	}

	return nil
}

// extraArtifacts returns the sorted paths present in the producing step's
// artifacts (arts) but absent from the consuming step's materials (mats) —
// i.e. artifacts produced upstream that nothing downstream consumes. Sorted
// output keeps error messages and logs deterministic.
func extraArtifacts(mats map[string]cryptoutil.DigestSet, arts map[string]cryptoutil.DigestSet) []string {
	var extra []string
	for path := range arts {
		if _, ok := mats[path]; !ok {
			extra = append(extra, path)
		}
	}
	sort.Strings(extra)
	return extra
}
