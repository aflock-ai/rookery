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
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/source"
)

// An external that declares diffIdentity may be satisfied by a review of an
// earlier commit of the same change whose diff the verifier measured to be the
// pushed head's (docs/design/planned/pushgate-review-diff-identity.md). The
// engine only binds and hands over facts; the external's rego decides.
//
// The verifier answers, from objects it holds itself, the diff identity and
// merge base of the commit under evaluation and of each listed earlier commit.
// A candidate the commit under evaluation does not bind is tried against each
// listed commit with the same binding checks; the first it binds to is its
// bound commit. Its rego then reads input.diffIdentity (head, bound) and, as
// input.mergeBase.commit, the bound commit's merge base. Nothing a predicate
// says reaches these inputs.

// DiffIdentityFact is what the verifier measured for one commit: its diff
// identity ("" when it could not be measured) and its merge base with main.
type DiffIdentityFact struct {
	Commit    string
	Identity  string
	MergeBase string
	// Pushers are the verified identities that pushed Commit to the
	// repository, as the verifier's push records hold them (a SPIFFE URI or
	// an email). A release can refuse a reviewer that pushed the reviewed
	// commit itself.
	Pushers []string
	// Excluded is every path the identity left out as generated, with the
	// mode and blob Commit holds there ("-" when deleted), as the verifier
	// computed it. ExcludedKnown says the verifier stated the list at all:
	// without it the input's excluded is null, never an empty list.
	Excluded      []DiffIdentityPath
	ExcludedKnown bool
}

// DiffIdentityPath is one path an identity left out, with its mode and blob.
type DiffIdentityPath struct {
	Path string
	Mode string
	Blob string
}

// DiffIdentityFacts is the verifier's answer for one verify: the commit under
// evaluation and the earlier commits a review of which may stand for it.
type DiffIdentityFacts struct {
	Algo string
	// Repository is the repository the push is to, as the verifier names it
	// (host/owner/name), never as a push or a predicate names it.
	Repository string
	Head       DiffIdentityFact
	Reviewed   []DiffIdentityFact
}

// DiffIdentity answers the facts. An error is no answer.
type DiffIdentity func(ctx context.Context) (DiffIdentityFacts, error)

// WithDiffIdentity supplies the facts an external that declares diffIdentity
// reads. Without it, or with no usable answer, such an external binds only the
// commit under evaluation, as an external without the declaration does.
func WithDiffIdentity(f DiffIdentity) VerifyOption {
	return func(vo *verifyOptions) { vo.diffIdentity = f }
}

// MaxDiffIdentityReviewed bounds the listed commits one verify searches for;
// an answer listing more binds none of them.
const MaxDiffIdentityReviewed = 20

// diffIdentityContextKey carries the facts into an external's rego input as
// input.diffIdentity. Like the other reserved keys it is not a step name.
const diffIdentityContextKey = "__diffIdentity__"

// commitInputKey names a commit in input.diffIdentity and input.mergeBase.
const commitInputKey = "commit"

var (
	diffIdentityValue = regexp.MustCompile(`^pdi/1:[0-9a-f]{64}$`)
	// A commit subject is bound by its sha1 digest (declaredCommitOf).
	diffIdentityCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// validateDiffIdentity refuses a diffIdentity external the engine cannot bind
// safely: it needs a commitSubject (the binding), signerInput and a rego (the
// rule reads input.diffIdentity), and mergeBase (a bound candidate reads its
// own commit's merge base), and it is not keyed by evidence.
func (p Policy) validateDiffIdentity() error {
	for _, name := range sortedNames(p.ExternalAttestations) {
		ext := p.ExternalAttestations[name]
		if !ext.DiffIdentity {
			continue
		}
		switch {
		case ext.CommitSubject == "":
			return fmt.Errorf("external attestation %q: diffIdentity needs commitSubject: a review is bound to a listed commit through it", name)
		case !ext.SignerInput || len(ext.RegoPolicies) == 0:
			return fmt.Errorf("external attestation %q: diffIdentity is read only by the external's rego as input.diffIdentity; it needs signerInput and a rego", name)
		case !ext.MergeBase:
			return fmt.Errorf("external attestation %q: diffIdentity needs mergeBase: a review bound to a listed commit reads that commit's merge base", name)
		case ext.SubjectFrom != nil:
			return fmt.Errorf("external attestation %q: diffIdentity does not combine with subjectFrom", name)
		}
	}
	return nil
}

func declaresDiffIdentity(externals map[string]ExternalAttestation) bool {
	for _, ext := range externals {
		if ext.DiffIdentity {
			return true
		}
	}
	return false
}

// diffIdentityFor asks the verifier once per verify. Any problem is no facts:
// an error, a head that is not the commit under evaluation, a malformed head.
// A listed commit that is malformed, has no merge base, or repeats is dropped;
// an identity that is not a pdi/1 value is read as unknown.
func diffIdentityFor(ctx context.Context, vo *verifyOptions, externals map[string]ExternalAttestation) *DiffIdentityFacts {
	if vo.diffIdentity == nil || !declaresDiffIdentity(externals) {
		return nil
	}
	f, err := vo.diffIdentity(ctx)
	if err != nil || !diffIdentityCommit.MatchString(f.Head.Commit) {
		return nil
	}
	if !slices.Contains(vo.subjectDigests, "sha1:"+f.Head.Commit) || (vo.commitBinding != "" && vo.commitBinding != f.Head.Commit) {
		return nil
	}
	clean := func(x DiffIdentityFact) DiffIdentityFact {
		if !diffIdentityValue.MatchString(x.Identity) {
			x.Identity = ""
		}
		if !objectID.MatchString(x.MergeBase) {
			x.MergeBase = ""
		}
		return x
	}
	out := &DiffIdentityFacts{Algo: f.Algo, Repository: f.Repository, Head: clean(f.Head)}
	seen := map[string]bool{f.Head.Commit: true}
	for _, r := range f.Reviewed {
		r = clean(r)
		if !diffIdentityCommit.MatchString(r.Commit) || r.MergeBase == "" || seen[r.Commit] {
			continue
		}
		seen[r.Commit] = true
		out.Reviewed = append(out.Reviewed, r)
	}
	if len(out.Reviewed) > MaxDiffIdentityReviewed {
		// Never a truncated list: the commit cut off could hold the newest
		// review of the same diff. Over the bound, only the exact head binds.
		out.Reviewed = nil
	}
	return out
}

// searchOptions widens the shared search of one predicate type to the listed
// commits when an external of that type declares diffIdentity. Every other
// external of the type still binds only the commit under evaluation, so the
// extra candidates are unbound for it.
func (d *DiffIdentityFacts) searchOptions(vo *verifyOptions, externals map[string]ExternalAttestation, key string, canonical func(string) string) *verifyOptions {
	if d == nil || len(d.Reviewed) == 0 {
		return vo
	}
	declared := false
	for _, ext := range externals {
		if ext.DiffIdentity && canonical(ext.PredicateType) == key {
			declared = true
		}
	}
	if !declared {
		return vo
	}
	cp := *vo
	cp.subjectDigests = slices.Clone(vo.subjectDigests)
	for _, r := range d.Reviewed {
		cp.subjectDigests = append(cp.subjectDigests, "sha1:"+r.Commit)
	}
	return &cp
}

// boundTo is vo for a candidate about listed commit r: r is the only subject,
// and the commit binding is r.
func boundTo(vo *verifyOptions, r DiffIdentityFact) *verifyOptions {
	cp := *vo
	cp.subjectDigests = []string{"sha1:" + r.Commit}
	cp.commitBinding = r.Commit
	return &cp
}

// diffIdentityBinding is a candidate bound to a listed commit.
type diffIdentityBinding struct {
	fact  DiffIdentityFact
	vo    *verifyOptions
	valid []cryptoutil.Verifier
	at    time.Time
	err   error
}

// forExternal is the facts rebind may use for one external: none when any
// candidate binds to the commit under evaluation. A review of the head itself
// always decides, so a later review of an earlier commit can never stand over
// it (its rounds are not that commit's peers).
func (d *DiffIdentityFacts) forExternal(ctx context.Context, vo *verifyOptions, name string, ext ExternalAttestation, envelopes []source.StatementEnvelope, declared []string, trustBundles map[string]TrustBundle, now time.Time) *DiffIdentityFacts {
	if d == nil || !ext.DiffIdentity || len(d.Reviewed) == 0 {
		return nil
	}
	for _, env := range envelopes {
		if _, _, unbound, _ := admitCandidate(ctx, vo, name, ext, env, declared, trustBundles, now); !unbound {
			return nil
		}
	}
	return d
}

// rebind tries a candidate the commit under evaluation left unbound against
// each listed commit in order, with every check admitCandidate makes. nil when
// it binds none (it stays unbound).
func (d *DiffIdentityFacts) rebind(ctx context.Context, vo *verifyOptions, name string, ext ExternalAttestation, env source.StatementEnvelope, declared []string, trustBundles map[string]TrustBundle, now time.Time) *diffIdentityBinding {
	if d == nil || !ext.DiffIdentity {
		return nil
	}
	for _, r := range d.Reviewed {
		bvo := boundTo(vo, r)
		valid, at, unbound, err := admitCandidate(ctx, bvo, name, ext, env, declared, trustBundles, now)
		if unbound {
			continue
		}
		return &diffIdentityBinding{fact: r, vo: bvo, valid: valid, at: at, err: err}
	}
	return nil
}

// input is input.diffIdentity for a candidate: the head's facts and, for a
// candidate bound to a listed commit, that commit's (else null). An unknown
// identity or merge base is null.
func (d *DiffIdentityFacts) input(bound *DiffIdentityFact) map[string]interface{} {
	orNull := func(s string) interface{} {
		if s == "" {
			return nil
		}
		return s
	}
	fact := func(f DiffIdentityFact) map[string]interface{} {
		pushers := make([]interface{}, 0, len(f.Pushers))
		for _, p := range f.Pushers {
			pushers = append(pushers, p)
		}
		var excluded interface{}
		if f.ExcludedKnown {
			list := make([]interface{}, 0, len(f.Excluded))
			for _, e := range f.Excluded {
				list = append(list, map[string]interface{}{"path": e.Path, "mode": e.Mode, "blob": e.Blob})
			}
			excluded = list
		}
		return map[string]interface{}{commitInputKey: f.Commit, "identity": orNull(f.Identity), "mergeBase": orNull(f.MergeBase), "pushers": pushers, "excluded": excluded}
	}
	in := map[string]interface{}{"algo": d.Algo, "repository": orNull(d.Repository), "head": fact(d.Head), "bound": nil}
	if bound != nil {
		in["bound"] = fact(*bound)
	}
	return in
}
