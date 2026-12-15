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

package policy

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
)

// Chained reach (docs/design/verify-by-artifact-chain.md).
//
// Verification searches only the caller's seeds, and relationship edges
// (BackRefs) are never followed: a BackRef is a claim about a relationship, and
// following one let a parent commit's evidence witness its child (HSEC1). A
// policy's artifactsFrom edge is different in kind. It names the step that
// must have PRODUCED the bytes a consumer step consumed, and the engine already
// proves that from two signed predicates (verifyCollectionArtifacts). What it
// could not do was FIND the producer without a seed for it.
//
// So a step S additionally searches the subject seeds of S-collections whose
// products include a material (path, sha256) of a collection that passed the
// gate of a step declaring artifactsFrom: [S]. Only gate-passed consumers seed,
// only toward the steps they name, and only from their signed, root-checked
// material leaves. Every collection the seeds reach is then searched, gated and
// artifact-checked exactly like a caller-seeded one, and one that no surviving
// consumer accepts is pruned (pruneChainOrphans). Chained seeds never become
// subjects the caller supplied, so they never reach a VSA's subject list.

// emptyFileSHA256 is the sha256 of zero bytes. Every step that touches an empty
// file at a path records it, so it identifies no particular producer.
const emptyFileSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// ErrChainOrphan rejects a collection the engine reached only through a chained
// seed when no surviving consumer accepts it as the producer of what it consumed.
type ErrChainOrphan struct {
	Step string
}

func (e ErrChainOrphan) Error() string {
	return fmt.Sprintf("step %q: collection was reached only through the materials of a consumer step, and no consumer that passed accepts it as their producer", e.Step)
}

// maxChainHops is a safety limit on chained-reach hops, not a bound the
// algorithm relies on. The step count is NOT a bound: a consumer reached in one
// hop can need, through its attestationsFrom context, a producer that only the
// next hop reaches, so discovery can take more hops than the artifactsFrom
// graph is deep. Chained seeds only grow and come from a finite corpus, so the
// loop ends on its own; hitting the limit is reported, never read as a verdict.
const maxChainHops = 64

// ErrChainReachNotConverged reports that chained reach was still discovering
// seeds when it hit its hop limit. The verify has no verdict.
type ErrChainReachNotConverged struct {
	Hops int
}

func (e ErrChainReachNotConverged) Error() string {
	return fmt.Sprintf("chained reach still finding producer seeds after %d hops; refusing to return a verdict on a partial search", e.Hops)
}

// runChainHops runs hop with the chained seeds gathered so far until a hop
// derives no seed it was not already given, and returns that hop's results.
func runChainHops(limit int, hop func(chained map[string][]string) (map[string]StepResult, map[string][]string, error)) (map[string]StepResult, error) {
	chained := map[string][]string{}
	for n := 1; ; n++ {
		results, derived, err := hop(chained)
		if err != nil {
			return nil, err
		}
		if !mergeChainedSeeds(chained, derived) {
			return results, nil
		}
		if n >= limit {
			return nil, ErrChainReachNotConverged{Hops: n}
		}
	}
}

// withChainedSeeds returns vo scoped to step: its seeds are the caller's plus
// the chained seeds for that step. With none it is vo itself, so a verify that
// reaches no chained seed searches exactly as before.
func (vo *verifyOptions) withChainedSeeds(step string) *verifyOptions {
	extra := vo.chainedSeeds[step]
	if len(extra) == 0 {
		return vo
	}
	scoped := *vo
	scoped.subjectDigests = append(append([]string(nil), vo.subjectDigests...), extra...)
	return &scoped
}

// withFreshSource returns vo over a copy of its verified source in the state a
// fresh verify starts from.
//
// A source may remember what it already returned within one verify (the
// seen-gitoid exclusion and search memo of judge-api's EntSource and of
// ArchivistaSource), which is sound only while the engine merges a step's
// results across repeat searches. A fixed-point round and a chained-reach hop
// each start from empty results, and the tentative-consumer search repeats a
// search the round already ran, so each needs the evidence returned again.
// Over the shared source the second hop's consumer search came back empty and
// the producer it reached was pruned as an orphan (#13116). A source that
// cannot fork is used as is: a stateful one then loses evidence in a later
// round, which can only fail the verify.
func (vo *verifyOptions) withFreshSource() *verifyOptions {
	fresh, ok := forkVerified(vo.verifiedSource)
	if !ok {
		return vo
	}
	scoped := *vo
	scoped.verifiedSource = fresh
	return &scoped
}

// deriveChainedSeeds returns, per producer step, the subject seeds of the
// collections that produced a material of a gate-passed consumer. It reads the
// round's results before artifact pruning: a consumer whose producer was never
// reached is exactly the one artifact pruning would remove.
//
// A source error is returned, never read as "no producer".
func (p Policy) deriveChainedSeeds(ctx context.Context, vo *verifyOptions, trustBundles map[string]TrustBundle, resultsByStep map[string]StepResult) (map[string][]string, error) {
	finder, ok := vo.verifiedSource.(source.ProducerSubjectFinder)
	if !ok || !source.CanFindProducers(vo.verifiedSource) {
		return nil, nil
	}
	callerSeeds := normalizedSeedSet(vo.subjectDigests)
	out := map[string][]string{}
	for _, name := range p.sortedStepNames() {
		step := p.Steps[name]
		if len(step.ArtifactsFrom) == 0 {
			continue
		}
		seeding, err := p.seedingConsumers(ctx, vo, trustBundles, step, resultsByStep[step.Name].Passed)
		if err != nil {
			return nil, err
		}
		leaves := consumerLeaves(vo, step, seeding)
		if len(leaves) == 0 {
			continue
		}
		if err := addProducerSeeds(ctx, finder, step, leaves, callerSeeds, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// isArtifactsFromProducer reports whether some step names step in artifactsFrom,
// which is the only way chained reach can reach it.
func (p Policy) isArtifactsFromProducer(step string) bool {
	for _, s := range p.Steps {
		if slices.Contains(s.ArtifactsFrom, step) {
			return true
		}
	}
	return false
}

// addProducerSeeds asks the source for the producers, in each step the
// consumer names in artifactsFrom, of the consumer's material leaves, and adds
// every seed the caller did not already supply. A source whose server cannot
// look producers up (source.ErrProducerLookupUnsupported) contributes nothing,
// and the source then reports so (source.FindsAllProducers is false), so the
// producer step is reported as never looked up by material rather than failing
// as an evidence error (#13343).
func addProducerSeeds(ctx context.Context, finder source.ProducerSubjectFinder, step Step, leaves []source.ProducerLeaf, callerSeeds map[string]struct{}, out map[string][]string) error {
	for _, producer := range step.ArtifactsFrom {
		seeds, err := finder.ProducerSubjects(ctx, producer, leaves)
		if errors.Is(err, source.ErrProducerLookupUnsupported) {
			err = nil
		}
		if err != nil {
			return fmt.Errorf("%w: finding producers of step %q for step %q: %w", ErrEvidenceUnavailable, producer, step.Name, err)
		}
		for _, seed := range seeds {
			if _, caller := callerSeeds[cryptoutil.NormalizeSubjectSeed(seed)]; !caller {
				out[producer] = append(out[producer], seed)
			}
		}
	}
	return nil
}

// seedingConsumers is the set whose materials name producer seeds: the step's
// gate-passed collections, plus its tentative consumers when its gate reads
// another step's record (3.2a).
func (p Policy) seedingConsumers(ctx context.Context, vo *verifyOptions, trustBundles map[string]TrustBundle, step Step, passed []PassedCollection) ([]PassedCollection, error) {
	if len(step.AttestationsFrom) == 0 {
		return passed, nil
	}
	tentative, err := p.tentativeConsumers(ctx, vo, trustBundles, step)
	if err != nil {
		return nil, err
	}
	return append(append([]PassedCollection(nil), passed...), tentative...), nil
}

// tentativeConsumers returns the collections of a consumer step whose own gate
// may depend on its producer (F34): the step reads another step's record
// through attestationsFrom, so a consumer that would pass once its producer is
// reached fails its gate on the hop before, and a consumer that fails its gate
// seeds nothing. These are the step's candidates for its own seeds that verify
// cryptographically, are signed by one of the step's functionaries and, under
// a commit binding, are the evaluated commit's evidence. Their gate (attestation
// types, Rego, AI) has NOT been run, so they are used for one thing only: to
// name producer seeds. They never pass a step, never reach Rego and never sign
// anything; a producer they reach is searched and gated in full, and dropped
// by the orphan rule unless a consumer that passed its own gate accepts it.
func (p Policy) tentativeConsumers(ctx context.Context, vo *verifyOptions, trustBundles map[string]TrustBundle, step Step) ([]PassedCollection, error) {
	stepVO := vo.withChainedSeeds(step.Name)
	if len(stepVO.subjectDigests) == 0 {
		return nil, nil
	}
	types := make([]string, 0, len(step.Attestations))
	for _, a := range step.Attestations {
		types = append(types, a.Type)
	}
	// The step's own search this round already consumed these candidates on a
	// seen-tracking source; a fresh copy returns them again.
	candidates, err := vo.withFreshSource().verifiedSource.Search(ctx, step.Name, stepVO.subjectDigests, types)
	if err != nil {
		return nil, fmt.Errorf("%w: searching step %q for tentative consumers: %w", ErrEvidenceUnavailable, step.Name, err)
	}
	cutoff := vo.cutoff.scoped()
	authorized := step.checkFunctionaries(ctx, cutoff, candidates, trustBundles).Passed
	// A tentative consumer is filtered by the commit binding alone.
	cutoff.settle(step, nil, nil, vo.commitBinding, false)
	out := make([]PassedCollection, 0, len(authorized))
	for _, pc := range authorized {
		if vo.commitBinding != "" && checkCommitBinding(step.Name, pc.Collection, vo.commitBinding) != nil {
			continue
		}
		out = append(out, pc)
	}
	return out, nil
}

// consumerLeaves returns the sha256 material leaves of the passed collections,
// read through the same hydration the artifactsFrom compare uses. A collection
// whose materials do not hydrate seeds nothing: it cannot pass that compare.
func consumerLeaves(vo *verifyOptions, step Step, passed []PassedCollection) []source.ProducerLeaf {
	seen := map[source.ProducerLeaf]struct{}{}
	for _, pc := range passed {
		_, mats, err := hydrateDownstreamMaterials(vo, step, pc)
		if err != nil {
			continue
		}
		for path, ds := range mats {
			v := strings.ToLower(ds[cryptoutil.DigestValue{Hash: crypto.SHA256}])
			if v == "" || v == emptyFileSHA256 {
				continue
			}
			seen[source.ProducerLeaf{Path: path, SHA256: v}] = struct{}{}
		}
	}
	leaves := make([]source.ProducerLeaf, 0, len(seen))
	for l := range seen {
		leaves = append(leaves, l)
	}
	sort.Slice(leaves, func(i, j int) bool {
		if leaves[i].Path != leaves[j].Path {
			return leaves[i].Path < leaves[j].Path
		}
		return leaves[i].SHA256 < leaves[j].SHA256
	})
	return leaves
}

// mergeChainedSeeds adds derived into chained and reports whether any step
// gained a seed it did not already have.
func mergeChainedSeeds(chained, derived map[string][]string) bool {
	grew := false
	for step, seeds := range derived {
		have := normalizedSeedSet(chained[step])
		for _, s := range seeds {
			k := cryptoutil.NormalizeSubjectSeed(s)
			if _, ok := have[k]; ok {
				continue
			}
			have[k] = struct{}{}
			chained[step] = append(chained[step], s)
			grew = true
		}
		sort.Strings(chained[step])
	}
	return grew
}

// pruneChainOrphans removes every passed collection that only a chained seed
// reached and that no surviving consumer accepts as its producer, repeating
// until nothing changes. Acceptance here is stricter than the artifact compare
// (producedAConsumedFile), so a removal can leave a consumer with no producer;
// the artifact fixed point re-runs after every pass that removed something,
// and a removed consumer can in turn orphan a deeper producer. Both only
// remove, so the loop terminates.
func (p Policy) pruneChainOrphans(ctx context.Context, vo *verifyOptions, resultsByStep map[string]StepResult) {
	if len(vo.chainedSeeds) == 0 {
		return
	}
	callerSeeds := normalizedSeedSet(vo.subjectDigests)
	names := p.sortedStepNames()
	for changed := true; changed; {
		changed = false
		for _, name := range names {
			s := p.Steps[name].Name
			if len(vo.chainedSeeds[s]) == 0 {
				continue
			}
			result := resultsByStep[s]
			kept := make([]PassedCollection, 0, len(result.Passed))
			for _, pc := range result.Passed {
				if len(closureIntersectOne(pc.Collection.CollectionEnvelope, callerSeeds)) > 0 || p.acceptedByConsumer(ctx, vo, s, pc, resultsByStep) {
					kept = append(kept, pc)
					continue
				}
				result.Rejected = append(result.Rejected, RejectedCollection{Collection: compactRejected(pc.Collection), Reason: ErrChainOrphan{Step: s}})
				changed = true
			}
			result.Passed = kept
			resultsByStep[s] = result
		}
		if changed {
			p.convergeArtifactPruning(ctx, vo, names, resultsByStep)
		}
	}
}

// acceptedByConsumer reports whether some surviving collection of a step that
// declares artifactsFrom: [producer] passes the artifact compare against pc
// alone.
func (p Policy) acceptedByConsumer(ctx context.Context, vo *verifyOptions, producer string, pc PassedCollection, resultsByStep map[string]StepResult) bool {
	view := make(map[string]StepResult, len(resultsByStep))
	for k, v := range resultsByStep {
		view[k] = v
	}
	only := resultsByStep[producer]
	only.Passed = []PassedCollection{pc}
	view[producer] = only
	for _, name := range p.sortedStepNames() {
		consumer := p.Steps[name]
		if !slices.Contains(consumer.ArtifactsFrom, producer) {
			continue
		}
		for _, kc := range resultsByStep[consumer.Name].Passed {
			if verifyCollectionArtifacts(ctx, vo, consumer, kc, view) == nil && producedAConsumedFile(vo, consumer, kc, pc) {
				return true
			}
		}
	}
	return false
}

// producedAConsumedFile reports whether pc's signed PRODUCTS hold at least one
// of kc's materials at the same path with the same sha256. The artifact compare
// alone is not enough here: it matches the consumer's materials against the
// producer's materials AND products, so a collection that merely consumed the
// same file would pass it, and the source's hint that reached pc is unsigned.
func producedAConsumedFile(vo *verifyOptions, consumer Step, kc, pc PassedCollection) bool {
	_, mats, err := hydrateDownstreamMaterials(vo, consumer, kc)
	if err != nil {
		return false
	}
	producer, err := pc.chainCollection()
	if err != nil || producer.VerifyInlineLeaves() != nil {
		return false
	}
	// A detached product inventory (forced by duplicate content or size) is
	// resolved the way the artifact compare resolves it, and held to the same
	// signed reference and root.
	if producer.ResolveInventories(inventoryLookup(vo), "product") != nil {
		return false
	}
	for _, att := range producer.Attestations {
		p, ok := att.Attestation.(attestation.Producer)
		if !ok {
			continue
		}
		for path, product := range p.Products() {
			want := strings.ToLower(product.Digest[cryptoutil.DigestValue{Hash: crypto.SHA256}])
			if want == "" || want == emptyFileSHA256 {
				continue
			}
			if got, ok := mats[path]; ok && strings.ToLower(got[cryptoutil.DigestValue{Hash: crypto.SHA256}]) == want {
				return true
			}
		}
	}
	return false
}

func normalizedSeedSet(seeds []string) map[string]struct{} {
	set := make(map[string]struct{}, len(seeds))
	for _, s := range seeds {
		set[cryptoutil.NormalizeSubjectSeed(s)] = struct{}{}
	}
	return set
}
