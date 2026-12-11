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
)

// MergeBase answers the merge base of the commit under evaluation and main, as
// the verifier itself holds them. An error is a refusal to answer.
type MergeBase func(ctx context.Context) (string, error)

// WithMergeBase supplies the answer an external that declares mergeBase reads.
// A verify without it refuses such a policy (ErrEvidenceUnavailable).
func WithMergeBase(f MergeBase) VerifyOption {
	return func(vo *verifyOptions) { vo.mergeBase = f }
}

// mergeBaseContextKey carries the verifier's merge base into an external's
// rego input as input.mergeBase. Like the other reserved keys it is not a
// valid step name, so no predicate or step can stand in for it.
const mergeBaseContextKey = "__mergeBase__"

// objectID is a full lower-case git object id, sha1 or sha256.
var objectID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// validateMergeBase refuses a mergeBase external the engine cannot hand the
// answer to: one without signerInput (its rego input is the bare predicate),
// one with no rego to read it, and one keyed by evidence (a subjectFrom
// external judges other commits than the one the merge base is of).
func (p Policy) validateMergeBase() error {
	for _, name := range sortedNames(p.ExternalAttestations) {
		ext := p.ExternalAttestations[name]
		if !ext.MergeBase {
			continue
		}
		switch {
		case !ext.SignerInput:
			return fmt.Errorf("external attestation %q: mergeBase needs signerInput: the answer is read as input.mergeBase", name)
		case len(ext.RegoPolicies) == 0:
			return fmt.Errorf("external attestation %q: mergeBase is read only by the external's rego, and it has none", name)
		case ext.SubjectFrom != nil:
			return fmt.Errorf("external attestation %q: mergeBase does not combine with subjectFrom", name)
		}
	}
	return nil
}

// externalMergeBase asks the verifier once for an external that declares
// mergeBase and answers what its rego reads, or nil when it does not declare
// it. No answer, an error or a value that is not an object id refuses the
// verify as unavailable: never a pass, never a candidate judged without it.
func externalMergeBase(ctx context.Context, vo *verifyOptions, name string, ext ExternalAttestation) (map[string]interface{}, error) {
	if !ext.MergeBase {
		return nil, nil
	}
	if vo.mergeBase == nil {
		return nil, fmt.Errorf("%w: external attestation %q: this verify has no merge base for the commit, so its mergeBase cannot be decided", ErrEvidenceUnavailable, name)
	}
	sha, err := vo.mergeBase(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: external attestation %q: the merge base could not be read: %w", ErrEvidenceUnavailable, name, err)
	}
	if !objectID.MatchString(sha) {
		return nil, fmt.Errorf("%w: external attestation %q: the merge base %q is not a full lower-case object id", ErrEvidenceUnavailable, name, sha)
	}
	return map[string]interface{}{commitInputKey: sha}, nil
}
