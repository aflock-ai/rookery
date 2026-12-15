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

package workflow

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/policysig"
	"github.com/aflock-ai/rookery/attestation/signer"
	"github.com/aflock-ai/rookery/attestation/slsa"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/sigstore/fulcio/pkg/certificate"
)

// PolicyVerifyConfigurer is implemented by the policyverify attestor plugin.
// It allows workflow to configure the attestor without importing it directly.
type PolicyVerifyConfigurer interface {
	attestation.Attestor
	SetPolicyEnvelope(env dsse.Envelope)
	SetPolicyVerificationOptions(opts *policysig.VerifyPolicySignatureOptions)
	SetSubjectDigests(digests []cryptoutil.DigestSet)
	SetCollectionSource(source source.Sourcer)
	SetAiServerURL(url string)
	SetKMSProviderOptions(opts map[string][]func(signer.SignerProvider) (signer.SignerProvider, error))
}

// PolicyVerifyResult is implemented by the policyverify attestor plugin.
// It allows workflow to extract verification results without importing it directly.
type PolicyVerifyResult interface {
	StepResults() map[string]policy.StepResult
	GetVerificationSummary() slsa.VerificationSummary
}

func VerifySignature(r io.Reader, verifiers ...cryptoutil.Verifier) (dsse.Envelope, error) {
	decoder := json.NewDecoder(r)
	envelope := dsse.Envelope{}
	if err := decoder.Decode(&envelope); err != nil {
		return envelope, fmt.Errorf("failed to parse dsse envelope: %w", err)
	}

	_, err := envelope.Verify(dsse.VerifyWithVerifiers(verifiers...))
	return envelope, err
}

type verifyOptions struct {
	verifyPolicySignatureOptions []policysig.Option
	runOptions                   []RunOption
	signers                      []cryptoutil.Signer
	subjectDigests               []cryptoutil.DigestSet
	collectionSource             source.Sourcer
	aiServerURL                  string
	maxSubjectFanout             int
	lazyWitness                  bool
	commitBinding                string
	reachableFromMain            policy.MainReachability
	servedMain                   policy.ServedMain
	mergeBase                    policy.MergeBase
	diffIdentity                 policy.DiffIdentity
	classScope                   *policy.ClassScope
	change                       *policy.ChangeContext
	algorithmCutoff              *policy.AlgorithmCutoff
	materialManifests            map[string][]byte
	inventoryLookup              func(string) ([]byte, bool)
	traceLookup                  func(string) ([]byte, bool)
	kmsProviderOptions           map[string][]func(signer.SignerProvider) (signer.SignerProvider, error)
}

type VerifyOption func(*verifyOptions)

// VerifyWithClassScope supplies which review classes the change under
// verification touches, so a policy's class-scoped steps (appliesTo) are
// selected. A verifier that cannot take it is an error, never ignored.
func VerifyWithClassScope(scope policy.ClassScope) VerifyOption {
	return func(vo *verifyOptions) { vo.classScope = &scope }
}

// VerifyWithSigners will configure the provided signers to be used to sign a DSSE envelope with the resulting
// policyverify attestor. See VerifyWithRunOptions for additional options.
func VerifyWithSigners(signers ...cryptoutil.Signer) VerifyOption {
	return func(vo *verifyOptions) {
		vo.signers = append(vo.signers, signers...)
	}
}

// VerifyWithSubjectDigests configured the "seed" subject digests to start evaluating a policy. This is typically
// the digest of the software artifact or some other identifying digest.
func VerifyWithSubjectDigests(subjectDigests []cryptoutil.DigestSet) VerifyOption {
	return func(vo *verifyOptions) {
		vo.subjectDigests = subjectDigests
	}
}

// VerifyWithCollectionSource configures the policy engine's sources for signed attestation collections.
// For example: disk or archivista are two typical sources.
func VerifyWithCollectionSource(source source.Sourcer) VerifyOption {
	return func(vo *verifyOptions) {
		vo.collectionSource = source
	}
}

// VerifyWithRunOptions forwards the provided RunOptions to the Run function that Verify calls.
func VerifyWithRunOptions(opts ...RunOption) VerifyOption {
	return func(vo *verifyOptions) {
		vo.runOptions = append(vo.runOptions, opts...)
	}
}

func VerifyWithPolicyFulcioCertExtensions(extensions certificate.Extensions) VerifyOption {
	return func(vo *verifyOptions) {
		vo.verifyPolicySignatureOptions = append(vo.verifyPolicySignatureOptions, policysig.VerifyWithPolicyFulcioCertExtensions(extensions))
	}
}

func VerifyWithPolicyCertConstraints(commonName string, dnsNames []string, emails []string, organizations []string, uris []string) VerifyOption {
	return func(vo *verifyOptions) {
		vo.verifyPolicySignatureOptions = append(vo.verifyPolicySignatureOptions, policysig.VerifyWithPolicyCertConstraints(commonName, dnsNames, emails, organizations, uris))
	}
}

// VerifyWithPolicyMinAssurance requires the policy signer to hold at least this assurance level.
func VerifyWithPolicyMinAssurance(level string) VerifyOption {
	return func(vo *verifyOptions) {
		vo.verifyPolicySignatureOptions = append(vo.verifyPolicySignatureOptions, policysig.VerifyWithPolicyMinAssurance(level))
	}
}

func VerifyWithPolicyTimestampAuthorities(verifiers []timestamp.TimestampVerifier) VerifyOption {
	return func(vo *verifyOptions) {
		vo.verifyPolicySignatureOptions = append(vo.verifyPolicySignatureOptions, policysig.VerifyWithPolicyTimestampAuthorities(verifiers))
	}
}

func VerifyWithPolicyCARoots(certs []*x509.Certificate) VerifyOption {
	return func(vo *verifyOptions) {
		vo.verifyPolicySignatureOptions = append(vo.verifyPolicySignatureOptions, policysig.VerifyWithPolicyCARoots(certs))
	}
}

func VerifyWithPolicyCAIntermediates(certs []*x509.Certificate) VerifyOption {
	return func(vo *verifyOptions) {
		vo.verifyPolicySignatureOptions = append(vo.verifyPolicySignatureOptions, policysig.VerifyWithPolicyCAIntermediates(certs))
	}
}

func VerifyWithAiServerURL(url string) VerifyOption {
	return func(vo *verifyOptions) {
		vo.aiServerURL = url
	}
}

func VerifyWithKMSProviderOptions(opts map[string][]func(signer.SignerProvider) (signer.SignerProvider, error)) VerifyOption {
	return func(vo *verifyOptions) {
		vo.kmsProviderOptions = opts
	}
}

// VerifyWithMaxSubjectFanout enables the policy engine's subject fan-out
// guard (policy.WithMaxSubjectFanout): closure digests matched by more than n
// candidates are hubs, and candidates connected to the verification closure
// only through hubs are rejected before the step gate. n <= 0 disables.
func VerifyWithMaxSubjectFanout(n int) VerifyOption {
	return func(vo *verifyOptions) {
		vo.maxSubjectFanout = n
	}
}

// VerifyWithLazyWitness enables the policy engine's minimum-witness Phase 1
// behaviour (policy.WithLazyStepSatisfaction): a step's candidate stream stops
// at the first collection that passes the step gate, instead of verifying
// every candidate the search matched.
//
// DEFAULT OFF, and verdict-invariant by construction — see
// policy.WithLazyStepSatisfaction for the three exclusions (AttestationsFrom
// policy shapes, an active subject fan-out guard, and any step the demand
// valve has pulled back).
func VerifyWithLazyWitness(enabled bool) VerifyOption {
	return func(vo *verifyOptions) {
		vo.lazyWitness = enabled
	}
}

// VerifyWithCommitBinding binds every step witness to commit
// (policy.WithCommitBinding): a collection counts for a step only when all of
// its git attestations name commit. Pass it for every verify whose subject is
// a commit.
//
// The zero value (no option, or "") is UNBOUND and keeps the historical
// behaviour, which is right only for verifies whose subject is not a commit,
// such as registry or image-digest gates. Unlike the other knobs, a non-empty
// binding is refused rather than dropped when the policyverify attestor cannot
// take it: an unbound verify is not a degraded commit-bound one, it can pass
// on another commit's evidence.
func VerifyWithCommitBinding(commit string) VerifyOption {
	return func(vo *verifyOptions) {
		vo.commitBinding = commit
	}
}

// VerifyWithReachableFromMain supplies policy.WithReachableFromMain: whether a
// commit is reachable from main as the caller holds it. A policy with a
// subjectFrom external refuses to verify without it. Like a commit binding,
// a non-nil answer is refused rather than dropped when the policyverify
// attestor cannot take it.
func VerifyWithReachableFromMain(f policy.MainReachability) VerifyOption {
	return func(vo *verifyOptions) {
		vo.reachableFromMain = f
	}
}

// VerifyWithServedMain supplies policy.WithServedMain: whether a commit is a
// main the caller served or holds. A subjectFrom external that declares
// servedMain refuses to verify without it; like the reachability answer, it
// is refused rather than dropped by an attestor that cannot take it.
func VerifyWithServedMain(f policy.ServedMain) VerifyOption {
	return func(vo *verifyOptions) {
		vo.servedMain = f
	}
}

// VerifyWithMergeBase supplies policy.WithMergeBase: the merge base of the
// commit under evaluation and main, as the caller holds them. An external that
// declares mergeBase refuses to verify without it, and an attestor that cannot
// take it refuses rather than drops it.
func VerifyWithMergeBase(f policy.MergeBase) VerifyOption {
	return func(vo *verifyOptions) {
		vo.mergeBase = f
	}
}

// VerifyWithDiffIdentity supplies policy.WithDiffIdentity: the diff
// identities of the commit under evaluation and of the earlier commits a
// review of which may stand for it, as the caller holds them. An attestor that
// cannot take them verifies without them, which binds the exact commit only.
func VerifyWithDiffIdentity(f policy.DiffIdentity) VerifyOption {
	return func(vo *verifyOptions) {
		vo.diffIdentity = f
	}
}

// VerifyWithChange supplies policy.WithChange: the change a policy's
// additions and waivers are judged against. An attestor that cannot take it
// refuses rather than verify as if no change was named.
func VerifyWithChange(cc policy.ChangeContext) VerifyOption {
	return func(vo *verifyOptions) { vo.change = &cc }
}

// VerifyWithAlgorithmCutoff supplies policy.WithAlgorithmCutoff: every
// step's functionary-matched signers are decided under it. An attestor that
// cannot take it refuses rather than verify without the cutoff.
func VerifyWithAlgorithmCutoff(c policy.AlgorithmCutoff) VerifyOption {
	return func(vo *verifyOptions) { vo.algorithmCutoff = &c }
}

// VerifyWithMaterialManifests supplies legacy manifests and modern inventories
// to policy.WithMaterialManifests. Legacy digests bind compact JSON; modern
// digests bind exact predicate bytes.
//
// Callers build the map from envelopes they already loaded — there is no fetch
// path. A collection whose material leaves are inline (the default) never
// consults it, so passing nothing is both valid and the norm.
func VerifyWithMaterialManifests(manifests map[string][]byte) VerifyOption {
	return func(vo *verifyOptions) {
		vo.materialManifests = manifests
	}
}

// VerifyWithInventoryLookup shares a caller's content-addressed inventory
// resolver with policy verification, for example to retain bodies for replay.
// If absent, the policy attestor uses the configured collection source.
func VerifyWithInventoryLookup(lookup func(string) ([]byte, bool)) VerifyOption {
	return func(vo *verifyOptions) { vo.inventoryLookup = lookup }
}

// VerifyWithTraceLookup resolves a command-run/v0.3 skeleton's companion by the
// sha256 the skeleton signs, for a companion not among the envelopes passed to
// VerifyWithMaterialManifests. The bytes are checked against that digest before use.
func VerifyWithTraceLookup(lookup func(string) ([]byte, bool)) VerifyOption {
	return func(vo *verifyOptions) { vo.traceLookup = lookup }
}

type VerifyResult struct {
	RunResult
	VerificationSummary slsa.VerificationSummary
	StepResults         map[string]policy.StepResult
	// ExternalResults are the external attestations as the engine decided them, when the verifying
	// attestor reports them (ExternalResults() on the policyverify attestor); nil otherwise.
	ExternalResults map[string]policy.ExternalResult
}

// applyOptionalVerifyCapabilities configures the policy-engine knobs that are
// asserted on the attestor rather than declared in PolicyVerifyConfigurer, so
// third-party attestor implementations keep compiling when a new one is added.
//
// The failure mode of that pattern is silence: rename the method and the
// assertion stops matching, the option reads as "on" in config, and the engine
// never sees it. Each knob below is pinned by a test in the policyverify plugin
// that asserts the attestor satisfies the EXACT anonymous interface used here.
//
// Every knob is written on every call, INCLUDING its zero value. A setter that
// runs only when the option is set leaves the previous call's value on a
// reused attestor: one configured with detached material manifests and then
// without would keep the first call's manifests and hydrate a verification
// from evidence that verification never loaded. The workflow owns the
// attestor's option state, so an unsupplied option means "none", not "as
// before"; the zero values are the engine's defaults (no fan-out cap, lazy
// witness off, no manifests, no commit binding).
//
// The commit binding is the one knob whose absence is not a safe default: an
// attestor that cannot take it would verify unbound while the caller believes
// it asked for a commit-bound verdict. A non-empty binding on such an
// attestor is an error.
func applyOptionalVerifyCapabilities(att attestation.Attestor, vo *verifyOptions) error {
	if mf, ok := att.(interface{ SetMaxSubjectFanout(int) }); ok {
		mf.SetMaxSubjectFanout(vo.maxSubjectFanout)
	}
	if lw, ok := att.(interface{ SetLazyWitness(bool) }); ok {
		lw.SetLazyWitness(vo.lazyWitness)
	}
	if mm, ok := att.(interface {
		SetMaterialManifests(map[string][]byte)
	}); ok {
		mm.SetMaterialManifests(vo.materialManifests)
	}
	if inv, ok := att.(interface {
		SetInventoryLookup(func(string) ([]byte, bool))
	}); ok {
		inv.SetInventoryLookup(vo.inventoryLookup)
	}
	if tl, ok := att.(interface {
		SetTraceLookup(func(string) ([]byte, bool))
	}); ok {
		tl.SetTraceLookup(vo.traceLookup)
	}
	if vo.classScope != nil {
		cs, ok := att.(interface{ SetClassScope(policy.ClassScope) })
		if !ok {
			return fmt.Errorf("policyverify attestor %T cannot take a class scope; refusing to verify without it", att)
		}
		cs.SetClassScope(*vo.classScope)
	}
	if err := applyMainAnswers(att, vo); err != nil {
		return err
	}
	cb, ok := att.(interface{ SetCommitBinding(string) })
	if !ok {
		if vo.commitBinding != "" {
			return fmt.Errorf("policyverify attestor %T cannot bind a verify to commit %s; refusing to verify unbound", att, vo.commitBinding)
		}
		return nil
	}
	cb.SetCommitBinding(vo.commitBinding)
	return nil
}

// applyMainAnswers hands the attestor the caller's answers about main:
// reachability, served mains and the merge base. Each is refused, never
// dropped, by an attestor that cannot take it.
func applyMainAnswers(att attestation.Attestor, vo *verifyOptions) error {
	if vo.reachableFromMain != nil {
		rf, ok := att.(interface{ SetReachableFromMain(policy.MainReachability) })
		if !ok {
			return fmt.Errorf("policyverify attestor %T cannot take a main-reachability answer; refusing to verify without it", att)
		}
		rf.SetReachableFromMain(vo.reachableFromMain)
	}
	if vo.servedMain != nil {
		sm, ok := att.(interface{ SetServedMain(policy.ServedMain) })
		if !ok {
			return fmt.Errorf("policyverify attestor %T cannot take a served-main answer; refusing to verify without it", att)
		}
		sm.SetServedMain(vo.servedMain)
	}
	if vo.mergeBase != nil {
		mb, ok := att.(interface{ SetMergeBase(policy.MergeBase) })
		if !ok {
			return fmt.Errorf("policyverify attestor %T cannot take a merge base; refusing to verify without it", att)
		}
		mb.SetMergeBase(vo.mergeBase)
	}
	// Written on every call, nil included, so a reused attestor never keeps the
	// previous verify's facts: no facts means a review of the exact head only.
	if di, ok := att.(interface{ SetDiffIdentity(policy.DiffIdentity) }); ok {
		di.SetDiffIdentity(vo.diffIdentity)
	}
	// Written on every call, nil included, so a reused attestor never keeps
	// the previous verify's change.
	if ch, ok := att.(interface{ SetChange(*policy.ChangeContext) }); ok {
		ch.SetChange(vo.change)
	} else if vo.change != nil {
		return fmt.Errorf("policyverify attestor %T cannot take a change; refusing to verify without it", att)
	}
	// Written on every call, nil included, like the change.
	if ac, ok := att.(interface {
		SetAlgorithmCutoff(*policy.AlgorithmCutoff)
	}); ok {
		ac.SetAlgorithmCutoff(vo.algorithmCutoff)
	} else if vo.algorithmCutoff != nil {
		return fmt.Errorf("policyverify attestor %T cannot take an algorithm cutoff; refusing to verify without it", att)
	}
	return nil
}

// Verify verifies a set of attestations against a provided policy. The set of attestations that satisfy the policy will be returned
// if verifiation is successful.
func Verify(ctx context.Context, policyEnvelope dsse.Envelope, policyVerifiers []cryptoutil.Verifier, opts ...VerifyOption) (VerifyResult, error) {
	vo := verifyOptions{}

	for _, opt := range opts {
		opt(&vo)
	}

	// Build policy signature verification options
	vo.verifyPolicySignatureOptions = append(vo.verifyPolicySignatureOptions, policysig.VerifyWithPolicyVerifiers(policyVerifiers))
	policyVerifyOpts := policysig.NewVerifyPolicySignatureOptions(vo.verifyPolicySignatureOptions...)

	// Create the policyverify attestor from the registry
	factory, ok := attestation.FactoryByName("policyverify")
	if !ok {
		return VerifyResult{}, fmt.Errorf("policyverify attestor not registered; import a preset or the policyverify plugin")
	}

	att := factory()
	configurer, ok := att.(PolicyVerifyConfigurer)
	if !ok {
		return VerifyResult{}, fmt.Errorf("policyverify attestor does not implement PolicyVerifyConfigurer")
	}

	// Configure the attestor
	configurer.SetPolicyEnvelope(policyEnvelope)
	configurer.SetPolicyVerificationOptions(policyVerifyOpts)
	configurer.SetKMSProviderOptions(vo.kmsProviderOptions)
	if vo.subjectDigests != nil {
		configurer.SetSubjectDigests(vo.subjectDigests)
	}
	if vo.collectionSource != nil {
		configurer.SetCollectionSource(vo.collectionSource)
	}
	if vo.aiServerURL != "" {
		configurer.SetAiServerURL(vo.aiServerURL)
	}
	if err := applyOptionalVerifyCapabilities(att, &vo); err != nil {
		return VerifyResult{}, err
	}

	if len(vo.signers) > 0 {
		vo.runOptions = append(vo.runOptions, RunWithSigners(vo.signers...))
	} else {
		vo.runOptions = append(vo.runOptions, RunWithInsecure(true))
	}

	vo.runOptions = append(vo.runOptions,
		RunWithAttestors([]attestation.Attestor{configurer}),
	)

	runResult, err := Run("policyverify", vo.runOptions...)
	return verifyResultFromRun(runResult, err)
}

// verifyResultFromRun reads the policyverify summary out of a run. A
// DetectionError is a verdict the attestor recorded (a required external
// missing or rejected, #8121): its FAILED summary is returned with the error
// so the caller can still write the VSA. Any other error reached no verdict.
func verifyResultFromRun(runResult RunResult, err error) (VerifyResult, error) {
	// A verification that reached no verdict was never written, before or
	// after the run refused to sign it (#25423): report the attestor's own
	// failure, not the signing refusal.
	var partial *PartialRunError
	if errors.As(err, &partial) {
		err = partial.Errs
	}
	if err != nil && !evidenceIsRecordable(err) {
		return VerifyResult{}, err
	}

	vr := VerifyResult{
		RunResult: runResult,
	}

	for _, att := range runResult.Collection.Attestations {
		if att.Type == slsa.VerificationSummaryPredicate {
			result, ok := att.Attestation.(PolicyVerifyResult)
			if !ok {
				return VerifyResult{}, fmt.Errorf("policyverify attestor does not implement PolicyVerifyResult")
			}

			vr.StepResults = result.StepResults()
			vr.VerificationSummary = result.GetVerificationSummary()
			if er, ok := att.Attestation.(interface {
				ExternalResults() map[string]policy.ExternalResult
			}); ok {
				vr.ExternalResults = er.ExternalResults()
			}
			break
		}
	}

	if err != nil {
		if vr.VerificationSummary.VerificationResult != slsa.FailedVerificationResult {
			return VerifyResult{}, err
		}
		return vr, err
	}
	if vr.VerificationSummary.VerificationResult != slsa.PassedVerificationResult {
		return vr, fmt.Errorf("policy verification failed")
	}

	return vr, nil
}
