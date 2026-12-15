// Copyright 2023 The Witness Contributors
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

package policyverify

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/policysig"
	"github.com/aflock-ai/rookery/attestation/signer"
	"github.com/aflock-ai/rookery/attestation/slsa"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/invopop/jsonschema"
)

const (
	Name    = "policyverify"
	Type    = slsa.VerificationSummaryPredicate
	RunType = attestation.VerifyRunType
)

var (
	_ attestation.Subjecter = &Attestor{}
	_ attestation.Attestor  = &Attestor{}
)

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor {
		return New()
	})
}

type Attestor struct {
	*policysig.VerifyPolicySignatureOptions
	slsa.VerificationSummary

	DenyReasons []DenyReason `json:"denyReasons"` // set by the platform verifier (judge-api attachDenyReasons); cilock verify signs stepResults instead
	// Steps is the stepResults extension of a VSA read back through this attestor (a parent
	// policy's external). Without it the parent sees the verdict but not which checks decided it.
	Steps              []slsa.VerificationStepResult `json:"stepResults,omitempty"`
	stepResults        map[string]policy.StepResult
	externalResults    map[string]policy.ExternalResult
	policyEnvelope     dsse.Envelope
	collectionSource   source.Sourcer
	subjectDigestSets  []cryptoutil.DigestSet
	aiServerURL        string
	maxSubjectFanout   int
	lazyWitness        bool
	commitBinding      string
	reachableFromMain  policy.MainReachability
	servedMain         policy.ServedMain
	mergeBase          policy.MergeBase
	diffIdentity       policy.DiffIdentity
	classScope         *policy.ClassScope
	change             *policy.ChangeContext
	algorithmCutoff    *policy.AlgorithmCutoff
	materialManifests  map[string][]byte
	inventoryLookup    func(string) ([]byte, bool)
	traceLookup        func(string) ([]byte, bool)
	kmsProviderOptions map[string][]func(signer.SignerProvider) (signer.SignerProvider, error)
}

type DenyReason struct {
	Reference      string `json:"reference"`
	CollectionName string `json:"collection_name"`
	Message        string `json:"message"`
}

func New() *Attestor {
	return &Attestor{
		VerifyPolicySignatureOptions: policysig.NewVerifyPolicySignatureOptions(),
	}
}

func (a *Attestor) Name() string {
	return Name
}

func (a *Attestor) Type() string {
	return Type
}

func (a *Attestor) RunType() attestation.RunType {
	return RunType
}

func (a *Attestor) Schema() *jsonschema.Schema {
	return jsonschema.Reflect(&a)
}

// PolicyVerifyConfigurer interface methods

func (a *Attestor) SetPolicyEnvelope(env dsse.Envelope) {
	a.policyEnvelope = env
}

func (a *Attestor) SetPolicyVerificationOptions(opts *policysig.VerifyPolicySignatureOptions) {
	a.VerifyPolicySignatureOptions = opts
}

// SetSubjectDigests records the seed subjects PRESERVING each digest's
// declared algorithm (the CLI stores a "sha1:<hex>" --subjects value under
// SHA-1). The policy engine's search consumes them as algorithm:value keys
// via seedDigestStrings; Subjects() re-emits each digest under its true
// algorithm instead of mislabeling everything sha256.
func (a *Attestor) SetSubjectDigests(digests []cryptoutil.DigestSet) {
	a.subjectDigestSets = append(a.subjectDigestSets, digests...)
}

// seedDigestStrings renders the seed subject digests as algorithm:value match
// keys (cryptoutil.SubjectDigestKey). Flattening them to bare values let a
// subject recorded under one algorithm match a seed computed under another
// (#9816). A digest whose algorithm has no wire name is an error. Passing its
// bare value on would let cryptoutil.NormalizeSubjectSeed re-bind it by shape
// (a 64-hex SHA-512 prefix becomes sha256), which is the cross-algorithm match
// this function exists to prevent.
func (a *Attestor) seedDigestStrings() ([]string, error) {
	var out []string
	for _, set := range a.subjectDigestSets {
		keys, err := cryptoutil.DigestSetSubjectKeys(set)
		if err != nil {
			return nil, fmt.Errorf("seed subject digest has no match algorithm: %w", err)
		}
		out = append(out, keys...)
	}
	return out, nil
}

func (a *Attestor) SetCollectionSource(src source.Sourcer) {
	a.collectionSource = src
}

func (a *Attestor) SetAiServerURL(url string) {
	a.aiServerURL = url
}

func (a *Attestor) SetKMSProviderOptions(opts map[string][]func(signer.SignerProvider) (signer.SignerProvider, error)) {
	a.kmsProviderOptions = opts
}

// SetMaxSubjectFanout enables the policy engine's subject fan-out guard for
// this verification (policy.WithMaxSubjectFanout). n <= 0 leaves it off.
func (a *Attestor) SetMaxSubjectFanout(n int) {
	a.maxSubjectFanout = n
}

// SetLazyWitness enables within-step stop-at-first-pass for this verification
// (policy.WithLazyStepSatisfaction — the minimum-witness Phase 1 option).
// DEFAULT OFF; see that option's doc for the soundness argument and the three
// exclusions. Note it is INERT whenever the subject fan-out guard is active,
// which is judge's production default.
func (a *Attestor) SetLazyWitness(enabled bool) {
	a.lazyWitness = enabled
}

// SetCommitBinding binds every step witness to commit
// (policy.WithCommitBinding). Empty is the unbound zero value, for verifies
// whose subject is not a commit.
func (a *Attestor) SetCommitBinding(commit string) {
	a.commitBinding = commit
}

// SetReachableFromMain supplies the main-reachability answer a subjectFrom
// external requires (policy.WithReachableFromMain).
func (a *Attestor) SetReachableFromMain(f policy.MainReachability) {
	a.reachableFromMain = f
}

// SetServedMain supplies the served-main answer a subjectFrom external with
// servedMain requires (policy.WithServedMain).
func (a *Attestor) SetServedMain(f policy.ServedMain) {
	a.servedMain = f
}

// SetMergeBase supplies the merge base an external with mergeBase reads
// (policy.WithMergeBase).
func (a *Attestor) SetMergeBase(f policy.MergeBase) {
	a.mergeBase = f
}

// SetDiffIdentity supplies the diff identities an external with
// diffIdentity reads (policy.WithDiffIdentity).
func (a *Attestor) SetDiffIdentity(f policy.DiffIdentity) {
	a.diffIdentity = f
}

// SetChange supplies the change a policy's additions and waivers are judged
// against (policy.WithChange). Nil clears it: the verify then reads no policy
// inputs, and a policy with an additions menu is refused.
func (a *Attestor) SetChange(cc *policy.ChangeContext) {
	if cc == nil {
		a.change = nil
		return
	}
	c := *cc
	a.change = &c
}

// SetClassScope supplies the review classes the change touches
// (policy.WithClassScope), which select the policy's class-scoped steps.
func (a *Attestor) SetClassScope(scope policy.ClassScope) {
	a.classScope = &scope
}

// SetMaterialManifests supplies legacy manifests and modern inventories to
// policy.WithMaterialManifests. Only legacy manifest JSON is normalized.
//
// The caller builds this from envelopes it ALREADY holds; the engine never
// fetches. A collection whose material leaves are inline — today's default —
// never consults it.
func (a *Attestor) SetMaterialManifests(manifests map[string][]byte) {
	a.materialManifests = manifests
}

func (a *Attestor) SetInventoryLookup(lookup func(string) ([]byte, bool)) {
	a.inventoryLookup = lookup
}

// SetTraceLookup supplies the resolver for command-run trace companions
// (docs/design/command-run-trace-sidecar.md): given the sha256 a signed
// command-run/v0.3 skeleton names in _meta.trace, it returns the companion's
// predicate bytes. When unset, Attest resolves them through the collection
// source, as it does for file inventories.
func (a *Attestor) SetTraceLookup(lookup func(string) ([]byte, bool)) {
	a.traceLookup = lookup
}

// attestation.TraceCompanionTypes and traceSubjectName identify a command-run
// trace companion envelope (traceCompanionType is its first version): its
// predicate is the trace body, and its one subject is the sha256 of that
// predicate. The predicate is held to
// attestation.MaxTraceCompanionBytes, the ceiling the producer signs under, so a
// companion cilock could sign is never one this lookup refuses (#13551).
const (
	traceCompanionType = attestation.TraceCompanionType
	traceSubjectName   = attestation.TraceCompanionSubject
)

// traceRetainedBytes bounds the companions one verification's lookup caches.
// It limits retention only: a companion past it is still fetched, verified and
// returned, uncached, so the order digests are asked in cannot refuse evidence.
// A variable so a test can reach the bound without allocating it.
var traceRetainedBytes = 512 << 20

func validTraceDigest(d string) bool {
	if len(d) != 64 {
		return false
	}
	for _, c := range d {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// traceFromCandidate returns the companion predicate bytes a candidate carries
// for digest, in the form the producer hashed (json.Marshal of the raw
// predicate: compact, HTML characters escaped), or false. It grants no signer
// authority; the engine still binds the bytes to the signed skeleton.
func traceFromCandidate(c source.StatementEnvelope, digest string) ([]byte, bool) {
	env := c.Envelope
	if env.PayloadType != intoto.PayloadType || len(env.Payload) == 0 || len(env.Payload) > attestation.MaxTraceCompanionBytes+4096 {
		return nil, false
	}
	var stmt intoto.Statement
	if err := json.Unmarshal(env.Payload, &stmt); err != nil || !attestation.IsTraceCompanionType(stmt.PredicateType) ||
		len(stmt.Predicate) == 0 || len(stmt.Predicate) > attestation.MaxTraceCompanionBytes {
		return nil, false
	}
	named := false
	for _, sub := range stmt.Subject {
		if sub.Name == traceSubjectName && sub.Digest["sha256"] == digest {
			named = true
		}
	}
	if !named {
		return nil, false
	}
	bound, err := json.Marshal(stmt.Predicate)
	if err != nil {
		return nil, false
	}
	sum := sha256.Sum256(bound)
	if hex.EncodeToString(sum[:]) != digest {
		return nil, false
	}
	return bound, true
}

// sourceTraceLookup resolves a trace companion through the caller's evidence
// source. Whatever the source returns is untrusted: a body is released only
// when it hashes to the digest asked for and its statement names that digest
// as the command-run-trace subject. Every returned candidate is inspected: a
// cap on inspection is one an uploader can fill with decoys under the digest.
func sourceTraceLookup(ctx context.Context, src source.Sourcer) func(string) ([]byte, bool) {
	cache := map[string][]byte{}
	missed := map[string]struct{}{}
	retained := 0
	return func(digest string) ([]byte, bool) {
		if body, ok := cache[digest]; ok {
			return body, true
		}
		if _, ok := missed[digest]; ok {
			return nil, false
		}
		if src == nil || !validTraceDigest(digest) {
			return nil, false
		}
		candidates, err := src.SearchByPredicateType(ctx, attestation.TraceCompanionTypes, []string{digest})
		if err != nil {
			log.Debugf("trace companion lookup %s: %v", digest, err)
			return nil, false
		}
		for _, c := range candidates {
			body, ok := traceFromCandidate(c, digest)
			if !ok {
				continue
			}
			if len(body) <= traceRetainedBytes-retained {
				cache[digest] = body
				retained += len(body)
			}
			return body, true
		}
		missed[digest] = struct{}{}
		log.Debugf("trace companion lookup %s: no exact match among %d candidates", digest, len(candidates))
		return nil, false
	}
}

// PolicyVerifyResult interface methods

func (a *Attestor) StepResults() map[string]policy.StepResult {
	return a.stepResults
}

// ExternalResults are the policy's external attestations as the engine decided them: which envelopes
// passed and which it refused, by external name.
func (a *Attestor) ExternalResults() map[string]policy.ExternalResult {
	return a.externalResults
}

func (a *Attestor) GetVerificationSummary() slsa.VerificationSummary {
	return a.VerificationSummary
}

func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	subjects := map[string]cryptoutil.DigestSet{}
	for _, set := range a.subjectDigestSets {
		for dv, digest := range set {
			// Each seed digest is emitted under its DECLARED algorithm — a
			// sha1-declared subject must not be recorded as sha256 in the
			// policyverify collection.
			subjects[fmt.Sprintf("artifact:%v", digest)] = cryptoutil.DigestSet{dv: digest}
		}
	}

	// The policy subject keeps only plain-hash entries (#13573). sigstore-go
	// (Kyverno, cosign v3) hex-decodes every subject digest and refuses the
	// whole VSA on a gitoid or dirhash value. The signed predicate's
	// policy.digest keeps the full set, so the VSA stays bound to the policy.
	if plain := plainHashDigests(a.Policy.Digest); len(plain) > 0 {
		subjects[fmt.Sprintf("policy:%v", a.Policy.URI)] = plain
	}
	return subjects
}

// plainHashDigests returns the entries of ds that are a bare hash, not a
// gitoid or a dirhash.
func plainHashDigests(ds cryptoutil.DigestSet) cryptoutil.DigestSet {
	out := cryptoutil.DigestSet{}
	for dv, v := range ds {
		if !dv.GitOID && !dv.DirHash {
			out[dv] = v
		}
	}
	return out
}

// optionalVerifyOpts returns the verify options that apply only when the
// caller set them. An unset commit binding adds nothing, so the verify stays
// unbound (see policy.WithCommitBinding).
func (a *Attestor) optionalVerifyOpts() []policy.VerifyOption {
	var opts []policy.VerifyOption
	if a.maxSubjectFanout > 0 {
		opts = append(opts, policy.WithMaxSubjectFanout(a.maxSubjectFanout))
	}
	if a.lazyWitness {
		opts = append(opts, policy.WithLazyStepSatisfaction(true))
	}
	if a.commitBinding != "" {
		opts = append(opts, policy.WithCommitBinding(a.commitBinding))
	}
	if a.reachableFromMain != nil {
		opts = append(opts, policy.WithReachableFromMain(a.reachableFromMain))
	}
	if a.mergeBase != nil {
		opts = append(opts, policy.WithMergeBase(a.mergeBase))
	}
	if a.diffIdentity != nil {
		opts = append(opts, policy.WithDiffIdentity(a.diffIdentity))
	}
	if a.servedMain != nil {
		opts = append(opts, policy.WithServedMain(a.servedMain))
	}
	if len(a.materialManifests) > 0 {
		opts = append(opts, policy.WithMaterialManifests(a.materialManifests))
	}
	if a.classScope != nil {
		opts = append(opts, policy.WithClassScope(*a.classScope))
	}
	if a.change != nil {
		opts = append(opts, policy.WithChange(*a.change))
	}
	if a.algorithmCutoff != nil {
		opts = append(opts, policy.WithAlgorithmCutoff(*a.algorithmCutoff))
	}
	return opts
}

// collectionVerificationOptions are the dsse options every collection is
// checked with: the policy's keys, roots, intermediates and timestamp
// authorities, and each root's declared leaf algorithms, so a leaf under a
// declaring root verifies only under the declared scheme.
func collectionVerificationOptions(pubkeys []cryptoutil.Verifier, bundles map[string]policy.TrustBundle, timestampVerifiers []timestamp.TimestampVerifier) []dsse.VerificationOption {
	roots := make([]*x509.Certificate, 0, len(bundles))
	intermediates := make([]*x509.Certificate, 0)
	for _, b := range bundles {
		roots = append(roots, b.Root)
		intermediates = append(intermediates, b.Intermediates...)
	}
	return append([]dsse.VerificationOption{
		dsse.VerifyWithVerifiers(pubkeys...),
		dsse.VerifyWithRoots(roots...),
		dsse.VerifyWithIntermediates(intermediates...),
		dsse.VerifyWithTimestampVerifiers(timestampVerifiers...),
	}, policy.LeafAlgorithmOptions(bundles)...)
}

// SetAlgorithmCutoff supplies the algorithm cutoff every step's signers are
// decided under (policy.WithAlgorithmCutoff). Nil clears it.
func (a *Attestor) SetAlgorithmCutoff(c *policy.AlgorithmCutoff) {
	a.algorithmCutoff = c
}

// policySignatureOptions are the configured policy-signature options with, under
// an algorithm cutoff, the policy's own signers decided by it as the steps'
// are (#25825). The configured options are copied, never edited.
func (a *Attestor) policySignatureOptions() *policysig.VerifyPolicySignatureOptions {
	if a.algorithmCutoff == nil {
		return a.VerifyPolicySignatureOptions
	}
	opts := policysig.NewVerifyPolicySignatureOptions()
	if a.VerifyPolicySignatureOptions != nil {
		cp := *a.VerifyPolicySignatureOptions
		opts = &cp
	}
	policysig.VerifyWithPolicySignerDecision(a.algorithmCutoff.PolicySignerDecision())(opts)
	return opts
}

func (a *Attestor) Attest(ctx *attestation.AttestationContext) error { //nolint:funlen,gocyclo // policy verification requires extensive setup
	if err := policysig.VerifyPolicySignature(ctx.Context(), a.policyEnvelope, a.policySignatureOptions()); err != nil {
		return fmt.Errorf("failed to verify policy signature: %w", err)
	}

	log.Info("policy signature verified")

	// The shared decoder, never json.Unmarshal: it refuses a policy type this
	// verifier does not know, decodes v0.2 strictly, and stamps the version
	// the engine checks before it honours Step.About.
	pol, err := policy.DecodePolicyEnvelope(a.policyEnvelope.PayloadType, a.policyEnvelope.Payload)
	if err != nil {
		return fmt.Errorf("failed to decode policy from envelope: %w", err)
	}

	pubKeysById, err := pol.PublicKeyVerifiers(a.kmsProviderOptions)
	if err != nil {
		return fmt.Errorf("failed to get public keys from policy: %w", err)
	}

	pubkeys := make([]cryptoutil.Verifier, 0)
	for _, pubkey := range pubKeysById {
		pubkeys = append(pubkeys, pubkey)
	}

	trustBundlesById, err := pol.TrustBundles()
	if err != nil {
		return fmt.Errorf("failed to load policy trust bundles: %w", err)
	}

	timestampAuthoritiesById, err := pol.TimestampAuthorityTrustBundles()
	if err != nil {
		return fmt.Errorf("failed to load policy timestamp authorities: %w", err)
	}

	timestampVerifiers := make([]timestamp.TimestampVerifier, 0)
	for _, timestampAuthority := range timestampAuthoritiesById {
		certs := make([]*x509.Certificate, 0, 1+len(timestampAuthority.Intermediates))
		certs = append(certs, timestampAuthority.Root)
		certs = append(certs, timestampAuthority.Intermediates...)
		timestampVerifiers = append(timestampVerifiers, timestamp.NewVerifier(timestamp.VerifyWithCerts(certs)))
	}

	// WithEvidenceHashes: the source releases raw payload bytes from results
	// after verification, so it must record their digests (with THIS context's
	// hash set) for the VSA's inputAttestations — the digest is the evidence
	// identity once the bytes are gone.
	verifiedSource := source.NewVerifiedSource(
		a.collectionSource,
		collectionVerificationOptions(pubkeys, trustBundlesById, timestampVerifiers)...,
	).WithEvidenceHashes(ctx.Hashes())

	lookup := a.inventoryLookup
	if lookup == nil {
		lookup = source.InventoryLookup(ctx.Context(), a.collectionSource)
	}
	traceLookup := a.traceLookup
	if traceLookup == nil {
		traceLookup = sourceTraceLookup(ctx.Context(), a.collectionSource)
	}
	seeds, err := a.seedDigestStrings()
	if err != nil {
		return err
	}
	verifyOpts := []policy.VerifyOption{
		policy.WithSubjectDigests(seeds),
		policy.WithInventoryLookup(lookup),
		policy.WithTraceLookup(traceLookup),
	}
	verifyOpts = append(verifyOpts, a.optionalVerifyOpts()...)
	verifyOpts = append(verifyOpts,
		policy.WithVerifiedSource(verifiedSource),
	)
	if a.aiServerURL != "" {
		verifyOpts = append(verifyOpts, policy.WithAiServerURL(a.aiServerURL))
	}

	accepted, stepResults, externalResults, policyErr := pol.VerifyWithExternals(ctx.Context(), verifyOpts...)
	if policyErr != nil {
		logStepResults(stepResults)
		if !isExternalVerdict(policyErr) {
			return fmt.Errorf("failed to verify policy: %w", policyErr)
		}
		accepted = false
	}

	a.stepResults = stepResults
	a.externalResults = externalResults
	logExternalRejections(policyErr, accepted, externalResults)

	a.VerificationSummary, err = verificationSummaryFromResults(ctx, a.policyEnvelope, stepResults, accepted, a.subjectDigestSets)
	if err != nil {
		return fmt.Errorf("failed to generate verification summary: %w", err)
	}
	a.InputAttestations = append(a.InputAttestations,
		externalInputAttestations(ctx, externalResults, accepted)...)

	if policyErr != nil {
		// The FAILED summary above is the evidence; the DetectionError keeps
		// it in the collection and the run still fails (#8121).
		return fmt.Errorf("failed to verify policy: %w (%w)", policyErr,
			attestation.DetectionError{Reason: "the FAILED verification summary is recorded"})
	}
	return nil
}

// logExternalRejections says which external was refused and why when the
// verify failed without an error naming it. A rejected external the policy
// does not require fails no verify by itself; the step that reads it does.
//
// A warning, not an error: a rejection is a verdict about the evidence, and
// the error level is kept for a verifier that could not answer. At error it
// was every error line judge-api wrote in an hour of prod (2026-11-26).
func logExternalRejections(policyErr error, accepted bool, results map[string]policy.ExternalResult) {
	if policyErr != nil || accepted {
		return
	}
	for _, line := range externalRejectionLines(results) {
		log.Warn(line)
	}
}

// externalRejectionLines names each external attestation the policy found and
// refused, with the rule's own message, in external-name order.
func externalRejectionLines(results map[string]policy.ExternalResult) []string {
	names := make([]string, 0, len(results))
	for name := range results {
		names = append(names, name)
	}
	sort.Strings(names)
	var lines []string
	for _, name := range names {
		for _, r := range results[name].Unbound {
			lines = append(lines, fmt.Sprintf("external attestation %q was found but is not bound to the commit: %v", name, r.Reason))
		}
		for _, r := range results[name].Rejected {
			lines = append(lines, fmt.Sprintf("external attestation %q was rejected: %v", name, r.Reason))
		}
	}
	return lines
}

func logStepResults(stepResults map[string]policy.StepResult) {
	for step, result := range stepResults {
		log.Warnf("Step %s: passed=%v, accepted=%d, rejected=%d",
			step, result.Analyze(), len(result.Passed), len(result.Rejected))
		for _, reject := range result.Rejected {
			log.Warnf("  rejected: %v", reject.Reason)
		}
	}
}

// isExternalVerdict reports whether a Verify error is a policy verdict rather
// than a failure to reach one (#8121). A required external that is missing, or
// whose every candidate the policy rejected, is judged exactly as a required
// step with no passing collection: FAILED. The engine returns it as an error
// only because it stops before the steps. An evaluator refusal or unreadable
// evidence nested inside it is still no verdict, and is never signed.
func isExternalVerdict(err error) bool {
	if policy.NoVerdict(err) {
		return false
	}
	switch err.(type) {
	case policy.ErrMissingExternalAttestation, policy.ErrExternalAttestationRejected:
		return true
	}
	return false
}

// evidenceDigest resolves the digest of the exact signed payload bytes a
// result was verified against. VerifiedSource releases raw payload bytes
// from results after verification, recording their digest set first
// (PayloadDigests) — prefer that. A result that still carries its payload
// (a source that does not release bytes) is digested directly, exactly as
// before. Never digest released (nil) bytes: that would record the digest
// of EMPTY input as the identity of real evidence.
func evidenceDigest(ctx *attestation.AttestationContext, ce source.CollectionEnvelope) (cryptoutil.DigestSet, bool) {
	if len(ce.PayloadDigests) > 0 {
		return ce.PayloadDigests, true
	}
	if len(ce.Envelope.Payload) == 0 {
		log.Debugf("skipping evidence descriptor for %s: payload released and no recorded digest", ce.Reference)
		return nil, false
	}
	digest, err := cryptoutil.CalculateDigestSetFromBytes(ce.Envelope.Payload, ctx.Hashes())
	if err != nil {
		log.Debugf("failed to calculate evidence hash: %v", err)
		return nil, false
	}
	return digest, true
}

// vsaPolicyURI is the policy type the VSA names: the signed envelope's own
// PayloadType, so a consumer learns which predicate, and so which step
// semantics, the verdict was reached under. The legacy witness v0.1 type is an
// alias of aflock v0.1 and an envelope with no type predates types; both name
// aflock v0.1, as every VSA did before, so a v0.1 policy's VSA is unchanged.
// Attest writes a VSA only for a policy policy.DecodePolicyEnvelope accepted,
// so in practice the input is one of the three allowlisted types; the other
// arms keep this function total.
func vsaPolicyURI(payloadType string) string {
	if payloadType == "" || payloadType == policy.LegacyPolicyPredicate {
		return policy.PolicyPredicate
	}
	return payloadType
}

// externalInputAttestations names the external evidence that decided the verdict (a parent
// policy's child VSAs), by the digest of each envelope's signed payload, in external-name order:
// the passed envelopes (after latest-decides, the decisive ones) and, for a failing verdict, the
// rejected ones too, as verificationSummaryFromResults does for collections. Without it a parent
// VSA does not say which child verdict it judged.
func externalInputAttestations(ctx *attestation.AttestationContext, externals map[string]policy.ExternalResult, accepted bool) []slsa.ResourceDescriptor {
	names := make([]string, 0, len(externals))
	for n := range externals {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []slsa.ResourceDescriptor
	add := func(name string, env source.StatementEnvelope) {
		if len(env.Envelope.Payload) == 0 {
			log.Warnf("external %q: envelope %s has no payload to digest; it is not named in the VSA", name, env.Reference)
			return
		}
		digest, err := cryptoutil.CalculateDigestSetFromBytes(env.Envelope.Payload, ctx.Hashes())
		if err != nil {
			log.Warnf("external %q: failed to digest envelope %s: %v", name, env.Reference, err)
			return
		}
		uri := env.Reference
		if uri == "" {
			uri = "external:" + name
		}
		out = append(out, slsa.ResourceDescriptor{URI: uri, Digest: digest})
	}
	for _, n := range names {
		er := externals[n]
		for _, p := range er.Passed {
			add(n, p.Envelope)
		}
		if !accepted {
			for _, r := range er.Rejected {
				add(n, r.Envelope)
			}
		}
	}
	return out
}

func verificationSummaryFromResults(ctx *attestation.AttestationContext, policyEnvelope dsse.Envelope, stepResults map[string]policy.StepResult, accepted bool, subjects []cryptoutil.DigestSet) (slsa.VerificationSummary, error) {
	inputAttestations := make([]slsa.ResourceDescriptor, 0, len(stepResults))
	for _, step := range stepResults {
		for _, collection := range step.Passed {
			digest, ok := evidenceDigest(ctx, collection.Collection.CollectionEnvelope)
			if !ok {
				continue
			}

			inputAttestations = append(inputAttestations, slsa.ResourceDescriptor{
				URI:    collection.Collection.Reference,
				Digest: digest,
			})
		}

		if !accepted {
			for _, collection := range step.Rejected {
				digest, ok := evidenceDigest(ctx, collection.Collection.CollectionEnvelope)
				if !ok {
					continue
				}

				inputAttestations = append(inputAttestations, slsa.ResourceDescriptor{
					URI:    collection.Collection.Reference,
					Digest: digest,
				})
			}
		}
	}

	policyDigest, err := cryptoutil.CalculateDigestSetFromBytes(policyEnvelope.Payload, ctx.Hashes())
	if err != nil {
		return slsa.VerificationSummary{}, fmt.Errorf("failed to calculate policy digest: %w", err)
	}

	verificationResult := slsa.FailedVerificationResult
	if accepted {
		verificationResult = slsa.PassedVerificationResult
	}

	return slsa.VerificationSummary{
		Verifier: slsa.Verifier{
			ID: slsa.PolicyVerifierID,
		},
		TimeVerified: time.Now(),
		ResourceURI:  vsaResourceURI(subjects),
		Policy: slsa.ResourceDescriptor{
			URI:    vsaPolicyURI(policyEnvelope.PayloadType),
			Digest: policyDigest,
		},
		InputAttestations:  inputAttestations,
		VerificationResult: verificationResult,
		VerifiedLevels:     slsa.VerifiedLevelsFor(verificationResult),
	}, nil
}

// vsaResourceURI names the verified artifact for the VSA's resourceUri: the
// first subject's sha256 as "sha256:<hex>", else its first digest by name.
// Empty when verification ran with no artifact subject.
func vsaResourceURI(subjects []cryptoutil.DigestSet) string {
	for _, set := range subjects {
		names, err := set.ToNameMap()
		if err != nil || len(names) == 0 {
			continue
		}
		if h := names["sha256"]; h != "" {
			return "sha256:" + h
		}
		keys := make([]string, 0, len(names))
		for k := range names {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return keys[0] + ":" + names[keys[0]]
	}
	return ""
}
